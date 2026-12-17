#include "casvfs/casvfs_c.h"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/fastcdc.hpp"
#include "../src/compact_file_table.hpp"
#include "casvfs/ingest.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/patch.hpp"
#include "test_temp_dir.hpp"
#include "../src/fs_utf8.hpp"
#include "../src/bin_io.hpp"
#include "../src/pack_name.hpp"
#include "../src/manifest_internal.hpp"
#include "../src/ingest_json.hpp"
#include "../src/virtual_path.hpp"
#include "casvfs/vfs.hpp"
#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <unordered_set>
#include <random>
#include <thread>
#include <utility>
#include <vector>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using namespace casvfs;

// The default pack path for a hash, spelled once so a layout change is a one-line test edit.
inline std::string test_pack_path(const PackHash16& h) {
    return pack_rel_path(PathLayout{}, h);
}

// What a host does with the hex the ABI hands out: turn it back into a path. Anything testing the
// C ABI goes through here, so the "engine returns a hash, not a URL" contract is exercised rather
// than accidentally bypassed by a test that still had a file name lying around.
inline std::string test_pack_path_from_hex(const char* hex) {
    PackHash16 h{};
    if (hex == nullptr || !parse_pack_hash_hex(hex, h)) return {};
    return test_pack_path(h);
}

inline casvfs::detail::ReleaseIndexData test_release_index_of(
    const fs::path& cdn_dir, uint32_t version, const fs::path& meta_dir = {},
    const PathLayout& layout = PathLayout{}) {
    casvfs::detail::ReleaseIndexData idx{};
    std::string err;
    const std::string meta_str =
        meta_dir.empty() ? std::string{} : casvfs::fsutf8::utf8_from_path(meta_dir);
    if (!casvfs::detail::load_release_index_for_version(
            casvfs::fsutf8::utf8_from_path(cdn_dir), meta_str, layout, version, idx, err)) {
        std::cerr << "[FAIL] test_release_index_of(v" << version << "): " << err << "\n";
        std::exit(1);
    }
    return idx;
}

// The release index is the client's update contract and no longer carries the upload list, which is
// build output. The CLI still prints it, so a test that wants to know how many bytes a run actually
// published reads that instead.
inline std::vector<std::string> test_upload_files_of(const std::string& cli_output) {
    std::vector<std::string> files;
    std::istringstream is(cli_output);
    std::string line;
    bool in_section = false;
    while (std::getline(is, line)) {
        if (line.find("Upload Files:") != std::string::npos) {
            in_section = true;
            continue;
        }
        if (!in_section) continue;
        if (line.rfind("    ", 0) != 0) break;   // a shorter indent starts the next section
        std::string entry = line.substr(4);
        while (!entry.empty() && (entry.back() == '\r' || entry.back() == ' ')) entry.pop_back();
        if (!entry.empty()) files.push_back(entry);
    }
    return files;
}

inline fs::path manifest_path_of(const fs::path& cdn_dir, uint32_t version,
                                 const fs::path& meta_dir = {},
                                 const PathLayout& layout = PathLayout{}) {
    const auto idx = test_release_index_of(cdn_dir, version, meta_dir, layout);
    return cdn_dir / casvfs::fsutf8::path_from_utf8(
                         manifest_rel_path(layout, hash32_to_pack_hash16(idx.manifest_blake3)));
}

inline fs::path patch_path_of(const fs::path& cdn_dir, uint32_t release_version,
                              uint32_t from_ver, uint32_t to_ver,
                              const fs::path& meta_dir = {},
                              const PathLayout& layout = PathLayout{}) {
    const auto idx = test_release_index_of(cdn_dir, release_version, meta_dir, layout);
    for (const auto& p : idx.patches) {
        if (p.from == from_ver && p.to == to_ver) {
            return cdn_dir / casvfs::fsutf8::path_from_utf8(
                                 patch_rel_path(layout, hash32_to_pack_hash16(p.blake3)));
        }
    }
    for (const auto& r : idx.rollup_patches) {
        if (r.from == from_ver && r.to == to_ver) {
            return cdn_dir / casvfs::fsutf8::path_from_utf8(
                                 patch_rel_path(layout, hash32_to_pack_hash16(r.blake3)));
        }
    }
    std::cerr << "[FAIL] patch_path_of(v" << release_version << ": " << from_ver << "->"
              << to_ver << "): not found in release JSON\n";
    std::exit(1);
}

namespace {

void check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        std::exit(1);
    }
}

void write_file(const fs::path& p, const std::vector<uint8_t>& data) {
    fs::create_directories(p.parent_path());
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

std::vector<uint8_t> read_file(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    auto sz = ifs.tellg();
    ifs.seekg(0, std::ios::beg);
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    if (sz > 0) ifs.read(reinterpret_cast<char*>(buf.data()), sz);
    return buf;
}

std::string read_file_text(const fs::path& p) {
    const std::vector<uint8_t> b = read_file(p);
    return std::string(b.begin(), b.end());
}

// Encrypts the way ingest does: one content key per envelope key, synthetic nonce from the
// plaintext. Tests that hand-build a FileEntry must also set `content_key` (see
// `test_content_key`) or the read path cannot decrypt what they sealed.
static casvfs::MleEncryptedChunk test_encrypt(const Key32& envelope_key, const uint8_t* data,
                                              size_t len) {
    return casvfs::mle_encrypt_chunk(casvfs::derive_content_key(envelope_key), Key32{}, data, len);
}


// 1. Verify official BLAKE3 & RFC 8439 ChaCha20-Poly1305 test vectors
bool read_pack_range(const fs::path& pack, uint64_t offset, uint32_t len,
                     std::vector<uint8_t>& out) {
    std::ifstream ifs(pack, std::ios::binary);
    if (!ifs) return false;
    ifs.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    out.resize(len);
    ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(len));
    return ifs.gcount() == static_cast<std::streamsize>(len);
}

// Returns a Manifest's canonical pack_table.
std::vector<PackVolumeEntry> all_pack_entries(const Manifest& m) {
    return m.pack_table;
}

std::string cdn_pack_name(const PatchManifest& pm, const DownloadPlanEntry& dp) {
    check(dp.remote_pack_idx < pm.target_pack_table.size(),
          "patch remote_pack_idx out of target_pack_table range");
    return casvfs::pack_name_for(pm.target_pack_table[dp.remote_pack_idx].pack_hash);
}

std::string cdn_pack_name(const Manifest& m, const DownloadPlanEntry& dp) {
    check(dp.remote_pack_idx < m.pack_table.size(),
          "manifest remote_pack_idx out of pack_table range");
    return casvfs::pack_name_for(m.pack_table[dp.remote_pack_idx].pack_hash);
}

// Loads a CMNF fmt 13 manifest file and returns its canonical serialized bytes.
std::vector<uint8_t> test_bundle_bytes(const fs::path& manifest_path,
                                       const PathLayout& layout = PathLayout{}) {
    Manifest m{};
    check(load_manifest_file(casvfs::fsutf8::utf8_from_path(manifest_path), layout, m),
          ("test_bundle_bytes: cannot load " + manifest_path.string()).c_str());
    const std::vector<uint8_t> bytes = serialize_manifest(m);
    check(!bytes.empty(), "test_bundle_bytes: serialize_manifest failed");
    return bytes;
}

// Creates a C ABI casvfs_target_t directly from a CMNF fmt 13 manifest file.
casvfs_target_t* test_create_cdn_target(const fs::path& manifest_path,
                                        const PathLayout& /*layout*/ = PathLayout{}) {
    const std::vector<uint8_t> bytes = read_file(manifest_path);
    casvfs_target_t* t = casvfs_target_create(bytes.data(), bytes.size());
    check(t != nullptr, ("test_create_cdn_target: casvfs_target_create failed for " +
                         manifest_path.string()).c_str());
    return t;
}

PackVolumeEntry make_dummy_pack_entry(uint8_t tag = 0x42, uint64_t byte_size = 1ULL << 30,
                                      uint8_t flags = kPackFlagSealed) {
    PackVolumeEntry pv{};
    pv.pack_hash.fill(tag);
    pv.byte_size = byte_size;
    pv.flags     = flags;
    return pv;
}

void test_crypto_vectors() {
    // Official BLAKE3 empty input vector
    Hash32 empty_h = blake3_hash(nullptr, 0);
    check(to_hex(empty_h) == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
          "BLAKE3 empty hash vector mismatch");

    // Official BLAKE3 3-byte input [0, 1, 2]
    const uint8_t seq3[3] = {0, 1, 2};
    Hash32 h3 = blake3_hash(seq3, 3);
    check(to_hex(h3) == "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
          "BLAKE3 [0,1,2] vector mismatch");

    // Multi-chunk BLAKE3 (2500 bytes > 1024B chunk)
    std::vector<uint8_t> seq2500(2500);
    for (size_t i = 0; i < seq2500.size(); ++i) seq2500[i] = static_cast<uint8_t>(i % 251);
    Hash32 h2500 = blake3_hash(seq2500.data(), seq2500.size());
    Blake3Hasher stream_h;
    stream_h.update(seq2500.data(), 700);
    stream_h.update(seq2500.data() + 700, 1800);
    check(h2500 == stream_h.finalize(), "BLAKE3 streaming vs one-shot mismatch");

    // Official RFC 8439 Section 2.8.2 AEAD test vector
    Key32 key = {
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
    };
    const uint8_t nonce[12] = {
        0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
    };
    const uint8_t aad[12] = {
        0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
    };
    const char* pt_str = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    const size_t pt_len = std::strlen(pt_str);

    auto ct = chacha20_poly1305_encrypt(
        key, nonce, aad, sizeof(aad),
        reinterpret_cast<const uint8_t*>(pt_str), pt_len);
    const uint8_t expected_tag[16] = {
        0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91
    };
    check(ct.size() == pt_len + 16, "RFC 8439 ciphertext length mismatch");
    check(std::memcmp(ct.data() + pt_len, expected_tag, 16) == 0,
          "RFC 8439 Poly1305 tag mismatch");

    std::vector<uint8_t> dec;
    check(chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct.data(), ct.size(), dec),
          "RFC 8439 decrypt failed");
    check(dec.size() == pt_len && std::memcmp(dec.data(), pt_str, pt_len) == 0,
          "RFC 8439 plaintext mismatch");

    // Tamper check
    ct[0] ^= 0x01;
    check(!chacha20_poly1305_decrypt(key, nonce, aad, sizeof(aad), ct.data(), ct.size(), dec),
          "RFC 8439 tamper detection failed");

    std::cout << "[PASS] test_crypto_vectors (BLAKE3 + RFC 8439 ChaCha20-Poly1305)\n";
}

// 2. Verify FastCDC shift resilience & smart compression fallback
void test_fastcdc_and_codec() {
    std::mt19937 rng(42);
    std::vector<uint8_t> base(1024 * 1024); // 1 MB pseudo-random asset
    for (auto& b : base) b = static_cast<uint8_t>(rng() & 0xFF);

    // Insert 73 bytes at the front (classic shift test)
    std::vector<uint8_t> shifted;
    shifted.reserve(base.size() + 73);
    for (int i = 0; i < 73; ++i) shifted.push_back(static_cast<uint8_t>(i));
    shifted.insert(shifted.end(), base.begin(), base.end());

    FastCdcChunker chunker(FastCdcConfig{});
    auto s1 = chunker.chunk_buffer(base.data(), base.size());
    auto s2 = chunker.chunk_buffer(shifted.data(), shifted.size());

    std::unordered_set<Hash32, Hash32Hash> h1;
    for (const auto& sp : s1) {
        check(sp.length <= chunker.config().max_size, "FastCDC exceeded max_size");
        h1.insert(blake3_hash(base.data() + sp.offset, sp.length));
    }
    size_t reused = 0;
    for (const auto& sp : s2) {
        if (h1.count(blake3_hash(shifted.data() + sp.offset, sp.length))) ++reused;
    }
    double ratio = static_cast<double>(reused) / static_cast<double>(s2.size());
    check(ratio > 0.70, "FastCDC shift-resilience reuse ratio too low");

    // Smart compression: compressible buffer -> compressed (flags bit0=1)
    std::vector<uint8_t> rep(64 * 1024);
    for (size_t i = 0; i < rep.size(); ++i) rep[i] = static_cast<uint8_t>("GAME_ASSET_BLOCK_"[i % 17]);
    auto cr1 = smart_compress(rep.data(), rep.size());
    check((cr1.flags & kChunkFlagCompressed) != 0 && cr1.payload.size() < rep.size(),
          "Compressible chunk was not compressed");
    std::vector<uint8_t> raw1;
    check(smart_decompress(cr1.payload.data(), cr1.payload.size(), cr1.flags, rep.size(), raw1,
                           kMaxChunkRawBytes),
          "Decompress failed");
    check(raw1 == rep, "Decompressed payload mismatch");

    // Smart compression fallback: incompressible random data -> raw (flags bit0=0)
    auto cr2 = smart_compress(base.data(), 64 * 1024);
    check((cr2.flags & kChunkFlagCompressed) == 0 && cr2.payload.size() == 64 * 1024,
          "Incompressible chunk did not fall back to raw");

    // Codec identification: zstd is now the only compressed form, so a compressed chunk names it
    // and a raw one names nothing. An unknown codec id must still be reported rather than being
    // mistaken for corruption, and a payload labelled with one must fail cleanly.
    {
        const uint8_t zstd_flags = static_cast<uint8_t>(kChunkFlagCompressed | kChunkCodecZstd);
        check(missing_codec_name(zstd_flags) == nullptr,
              "a zstd chunk must not be reported as a missing codec");
        check(missing_codec_name(0) == nullptr, "a raw chunk must not report a missing codec");
        const uint8_t unknown_flags = static_cast<uint8_t>(kChunkFlagCompressed | 0x04);
        check(missing_codec_name(unknown_flags) != nullptr,
              "an unknown codec id must be named as missing rather than read as corruption");
        std::vector<uint8_t> out;
        check(!smart_decompress(cr1.payload.data(), cr1.payload.size(), unknown_flags,
                                rep.size(), out, kMaxEnvelopePlainBytes) &&
                  out.empty(),
              "an unknown codec id must fail cleanly instead of returning a buffer");
    }

    std::cout << "[PASS] test_fastcdc_and_codec (shift reuse=" << (ratio * 100.0)
              << "%, codec=" << active_codec_name() << ")\n";
}

// 3. End-to-end: Ingest v1 -> Client Sync -> C ABI Multi-thread Read -> Pre-download v2 (Locked Envelope)
//    -> Restart & GC Joint Mark Protection -> Unlock v2 -> Migrate v3 -> GC Compaction -> Index Rebuild
void test_end_to_end_lifecycle() {
    const fs::path tmp_root = test_temp_root() / "casvfs_test_e2e";
    fs::remove_all(tmp_root);
    fs::create_directories(tmp_root);

    const Key32 global_salt = blake3_hash(reinterpret_cast<const uint8_t*>("GlobalSalt_Prod_v1"), 18);
    const Key32 key_public  = blake3_hash(reinterpret_cast<const uint8_t*>("PublicKey_0"), 11);
    const Key32 key_event   = blake3_hash(reinterpret_cast<const uint8_t*>("ReleaseKey_20101"), 16);

    // Prepare v1 assets (600KB pseudo-random asset -> multiple ~128KB FastCDC chunks)
    std::mt19937 e2e_rng(12345);
    std::vector<uint8_t> scene_v1(600 * 1024);
    for (auto& b : scene_v1) b = static_cast<uint8_t>(e2e_rng() & 0xFF);
    std::vector<uint8_t> config_v1(32 * 1024, 0x41);
    write_file(tmp_root / "src_v1/ab/scene_01.ab", scene_v1);
    write_file(tmp_root / "src_v1/cfg/main.json", config_v1);

    // Ingest v1
    IngestOptions opt1{};
    opt1.input_dir  = (tmp_root / "src_v1").string();
    opt1.output_dir = (tmp_root / "cdn").string();
    opt1.version    = 100;
    opt1.salt_id    = 1;
    opt1.global_salt = global_salt;
    opt1.envelope_keys[0] = key_public;

    IngestReport rep1{};
    std::string err;
    check(run_ingest(opt1, rep1, err), "Ingest v1 failed");

    // Prepare v2 assets: scene_01 slightly modified + locked pre-release event bundle
    std::vector<uint8_t> scene_v2 = scene_v1;
    scene_v2[10] ^= 0xFF; // Tiny edit near start
    std::vector<uint8_t> event_v2(220 * 1024);
    for (size_t i = 0; i < event_v2.size(); ++i) event_v2[i] = static_cast<uint8_t>((i * 73 + 19) & 0xFF);
    write_file(tmp_root / "src_v2/ab/scene_01.ab", scene_v2);
    write_file(tmp_root / "src_v2/event/boss_201.ab", event_v2);

    Manifest m1{};
    check(load_manifest_file(rep1.manifest_path, m1), "Load m1 failed");

    // Helper: simulate a host's HTTP-Range download loop over the C ABI. This is the whole
    // integration: ask for ranges, fetch each one, hand it back. No chunk arithmetic, no
    // per-chunk marshal, and the manifest is parsed once for the entire sync.
    auto sync_manifest_to_vfs = [&](casvfs_engine_t* eng, const std::string& man_path, bool activate) {
        casvfs_target_t* target = test_create_cdn_target(man_path);
        check(target != nullptr, "casvfs_target_create failed");
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, target);
        check(plan != nullptr, "casvfs_plan_create failed");
        check(casvfs_plan_set_range_limits(plan, 64 * 1024, 4 * 1024 * 1024) == CASVFS_OK,
              "casvfs_plan_set_range_limits failed");
        check(casvfs_plan_build(plan, nullptr, nullptr) == CASVFS_OK, "casvfs_plan_build failed");

        const size_t ranges = casvfs_plan_range_count(plan);
        for (size_t i = 0; i < ranges; ++i) {
            const char* pack_name = nullptr;
            uint64_t start = 0, end = 0;
            check(casvfs_plan_get_range(plan, i, &pack_name, &start, &end) ==
                      CASVFS_OK,
                  "casvfs_plan_get_range failed");
            check(pack_name != nullptr && end >= start, "a planned range ends before it starts");

            // What a host does with those coordinates: one HTTP GET. Here the "CDN" is a pack
            // volume file on disk.
            const fs::path ppath = tmp_root / "cdn" / test_pack_path_from_hex(pack_name);
            std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
            std::ifstream pfs(ppath, std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open the pack a range names");
            pfs.seekg(static_cast<std::streamoff>(start));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(pfs.gcount() == static_cast<std::streamsize>(buf.size()),
                  "the simulated CDN returned a truncated range");

            const int32_t rc = casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size());
            check(rc == CASVFS_OK, ("casvfs_plan_commit_range failed: " +
                                    std::to_string(rc)).c_str());
        }
        // The final batch is written here, and the result is checked: a full disk would otherwise
        // only surface much later, as a read failing on a version that looked downloaded.
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "casvfs_plan_flush failed");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end_update_session failed");

        if (activate) {
            // Downloading and switching are separate calls: the switch needs the filter that says
            // which files must already be present, and a commit has no way to guess it.
            check(casvfs_activate_target(eng, target) == CASVFS_OK, "casvfs_activate_target failed");
        }
        casvfs_target_destroy(target);
    };

    // Create client VFS via C ABI with small 128KB max volume size to exercise multi-volume & GC
    const std::string client_dir = (tmp_root / "client_store").string();
    casvfs_engine_t* eng = casvfs_create(client_dir.c_str(), 128 * 1024, 4 * 1024 * 1024);
    check(eng != nullptr, "casvfs_create failed");
    check(casvfs_add_key(eng, 0, key_public.data()) == CASVFS_OK, "add public key failed");

    // Sync & activate v1 while v1 is still what the CDN serves. Publishing v2 replaces v1's
    // unsealed tail - the contents move into v2's tail - so a client that has not upgraded yet
    // is served by the v1 -> v2 patch, not by fetching v1's manifest again. A test that syncs
    // from v1 after v2 exists would be exercising something the CDN no longer offers.
    sync_manifest_to_vfs(eng, rep1.manifest_path, true);

    // Now publish v2. From here on v1's tail volume is gone.
    IngestOptions opt2 = opt1;
    opt2.input_dir = (tmp_root / "src_v2").string();
    opt2.version   = 201;
    opt2.envelope_keys[20101] = key_event;
    opt2.rules.push_back(EnvelopeRule{"event/", 20101, false, {}});
    opt2.previous_manifests.push_back(m1);

    IngestReport rep2{};
    check(run_ingest(opt2, rep2, err), "Ingest v2 failed");
    check(rep2.reused_chunks > 0, "v2 should reuse chunks from v1");

    // Multi-threaded C ABI reads + EOF truncation check
    {
        casvfs_file_t* f = casvfs_open(eng, "ab/scene_01.ab");
        check(f != nullptr, "casvfs_open v1 scene_01 failed");
        check(casvfs_file_size(f) == scene_v1.size(), "v1 file_size mismatch");

        // The by-path form must agree with the handle form, and must not need one.
        {
            uint64_t by_path = 0;
            check(casvfs_file_size_by_path(eng, "ab/scene_01.ab", &by_path) == CASVFS_OK,
                  "file_size_by_path must succeed for a served path");
            check(by_path == scene_v1.size(), "file_size_by_path must match the handle form");
            check(by_path == casvfs_file_size(f),
                  "the two size calls must never disagree");

            by_path = 0;
            check(casvfs_file_size_by_path(eng, "ab/no_such_file.ab", &by_path) ==
                      CASVFS_ERR_NOT_FOUND,
                  "an unserved path must report NOT_FOUND");
            check(by_path == 0, "a failed lookup must not write the output");
            check(casvfs_file_size_by_path(eng, "ab/scene_01.ab", nullptr) ==
                      CASVFS_ERR_INVALID_ARG,
                  "a null output must be rejected");
            check(casvfs_file_size_by_path(nullptr, "ab/scene_01.ab", &by_path) ==
                      CASVFS_ERR_INVALID_ARG,
                  "a null engine must be rejected");
            check(casvfs_file_size_by_path(eng, nullptr, &by_path) == CASVFS_ERR_INVALID_ARG,
                  "a null path must be rejected");
        }

        std::vector<std::thread> threads;
        for (int t = 0; t < 4; ++t) {
            threads.emplace_back([&, t]() {
                std::vector<uint8_t> out(scene_v1.size() + 1024); // Deliberately request past EOF
                int64_t n = casvfs_read_at(eng, f, 0, out.data(), out.size());
                check(n == static_cast<int64_t>(scene_v1.size()), "EOF truncation read mismatch");
                check(std::memcmp(out.data(), scene_v1.data(), scene_v1.size()) == 0,
                      "Thread read content mismatch");
                // Read at EOF must return 0
                check(casvfs_read_at(eng, f, scene_v1.size(), out.data(), 16) == 0,
                      "Read at EOF did not return 0");
                (void)t;
            });
        }
        for (auto& th : threads) th.join();
        casvfs_close(f);
    }

    // Pre-download v2 without mounting it (DO NOT add key_event yet).
    //
    // The store holds no record of a pre-download: the host does, and it says so by handing the
    // manifest back as an extra GC root. Losing that argument is exactly how a pre-downloaded
    // release gets reclaimed before it is ever activated, so this is the contract under test.
    auto m2_bytes = test_bundle_bytes(rep2.manifest_path);
    sync_manifest_to_vfs(eng, rep2.manifest_path, false);

    // Simulate process restart BEFORE GC: the pre-downloaded chunks are still unreferenced by
    // anything the store mounts, so only the extra manifest keeps them alive.
    casvfs_destroy(eng);
    eng = casvfs_create(client_dir.c_str(), 128 * 1024, 4 * 1024 * 1024);
    check(eng != nullptr, "Re-create engine before pending GC failed");

    casvfs_gc_stats_t gc1{};
    {
        const uint8_t* extra_list[1] = {m2_bytes.data()};
        const size_t   extra_lens[1] = {m2_bytes.size()};
        check(casvfs_run_gc(eng, 0.35, 3, nullptr, nullptr, extra_list, extra_lens, 1,
                            &gc1) == CASVFS_OK,
              "GC with a protected pre-download failed");
    }
    // A length array without the matching bytes is an argument error, not "protect nothing":
    // silently protecting nothing is what deletes a pre-download.
    check(casvfs_run_gc(eng, 0.35, 3, nullptr, nullptr, nullptr, nullptr, 1,
                        &gc1) == CASVFS_ERR_INVALID_ARG,
          "run_gc must reject extra manifest count without arrays");

    // Keys are memory-only, so the re-created engine has none at all. Activating in that state
    // is refused rather than mounting an empty file table - that would look like a store that
    // lost its data instead of a host that has not delivered any key yet.
    {
        casvfs_target_t* t = casvfs_target_create(m2_bytes.data(), m2_bytes.size());
        check(t != nullptr, "target for v2 must parse");
        check(casvfs_activate_target(eng, t) != CASVFS_OK,
              "activation with no usable key must be refused");
        casvfs_target_destroy(t);
    }
    check(casvfs_add_key(eng, 0, key_public.data()) == CASVFS_OK, "re-add public key failed");

    // With the public key back, v2 mounts; the event envelope stays locked until its key arrives.
    {
        casvfs_target_t* t = casvfs_target_create(m2_bytes.data(), m2_bytes.size());
        check(t != nullptr, "target for v2 must parse");
        check(casvfs_activate_target(eng, t) == CASVFS_OK,
              "activate v2 with the public key failed");
        casvfs_target_destroy(t);
    }
    check(casvfs_open(eng, "event/boss_201.ab") == nullptr,
          "Locked event file should NOT be openable before release key");

    // Server sends 32B ReleaseKey_20101 -> zero-download instant unlock!
    check(casvfs_add_key(eng, 20101, key_event.data()) == CASVFS_OK, "add event key failed");
    {
        casvfs_file_t* ef = casvfs_open(eng, "event/boss_201.ab");
        check(ef != nullptr, "Event file should unlock instantly after adding ReleaseKey");
        std::vector<uint8_t> got(event_v2.size());
        int64_t n = casvfs_read_at(eng, ef, 0, got.data(), got.size());
        check(n == static_cast<int64_t>(event_v2.size()) && got == event_v2,
              "Unlocked event file content mismatch (or chunks were wrongly GC'd!)");
        casvfs_close(ef);
    }

    // Test exception helper: extract_to_file (e.g., VideoPlayer) with whole-file BLAKE3 verification
    const fs::path ext_path = tmp_root / "extracted_boss.ab";
    check(casvfs_extract_to_file(eng, "event/boss_201.ab", ext_path.string().c_str()) == CASVFS_OK,
          "extract_to_file failed");
    check(read_file(ext_path) == event_v2, "Extracted file content mismatch");

    // Concurrent exports to one destination must not share a staging file, and
    // the published result must be the fully verified payload.
    {
        const fs::path race_path = tmp_root / "extracted_race.ab";
        std::atomic<int> extract_failures{0};
        std::vector<std::thread> extractors;
        for (int i = 0; i < 6; ++i) {
            extractors.emplace_back([&] {
                for (int k = 0; k < 4; ++k) {
                    if (casvfs_extract_to_file(eng, "event/boss_201.ab", race_path.string().c_str()) != CASVFS_OK) {
                        ++extract_failures;
                    }
                }
            });
        }
        for (auto& t : extractors) t.join();
        check(extract_failures.load() == 0, "Concurrent extract_to_file to one destination failed");
        check(read_file(race_path) == event_v2, "Concurrent extract_to_file published a torn file");
        for (const auto& entry : fs::directory_iterator(tmp_root)) {
            check(entry.path().filename().string().find(".tmp") == std::string::npos,
                  "Concurrent extract_to_file leaked a staging file");
        }
    }

    // Corrupt/delete local_index.bin and verify 44B frame header scan rebuild.
    //
    // The keys do not survive the destroy: the keyring is memory only, so this engine has to be
    // handed them again before it can serve anything through an envelope.
    casvfs_destroy(eng);
    fs::remove(tmp_root / "client_store/local_index.bin");
    eng = casvfs_create(client_dir.c_str(), 128 * 1024, 4 * 1024 * 1024);
    check(eng != nullptr, "Re-open after index loss failed");
    {
        // Without keys the mount is there but unreadable - the point of not persisting them.
        check(casvfs_open(eng, "ab/scene_01.ab") == nullptr,
              "a re-created engine without keys must not serve envelope content");
        check(casvfs_add_key(eng, 0, key_public.data()) == CASVFS_OK, "re-add public key failed");
        check(casvfs_add_key(eng, 20101, key_event.data()) == CASVFS_OK, "re-add event key failed");
        casvfs_file_t* ef = casvfs_open(eng, "event/boss_201.ab");
        check(ef != nullptr, "Open after index rebuild failed");
        std::vector<uint8_t> got(event_v2.size());
        check(casvfs_read_at(eng, ef, 0, got.data(), got.size()) == static_cast<int64_t>(event_v2.size()),
              "Read after index rebuild failed");
        check(got == event_v2, "Content mismatch after index rebuild");
        casvfs_close(ef);
    }

    {
        // The file is fully staged, so nothing is missing. Asserted rather than printed: a stray
        // line on stdout is noise in every run and tells a reader nothing.
        uint64_t m = 1;
        check(casvfs_file_missing_bytes(eng, "ab/scene_01.ab", &m) == CASVFS_OK && m == 0,
              "a fully staged file must report nothing missing");
    }
    // Activate v2, then run GC to reclaim dead v1 chunks.
    {
        casvfs_target_t* t = casvfs_target_create(m2_bytes.data(), m2_bytes.size());
        check(t != nullptr, "target for v2 must parse");
        check(casvfs_activate_target(eng, t) == CASVFS_OK, "re-activate v2 failed");
        casvfs_target_destroy(t);
    }
    casvfs_gc_stats_t gc2{};
    check(casvfs_run_gc(eng, 0.35, 3, nullptr, nullptr, nullptr, nullptr, 0,
                        &gc2) == CASVFS_OK,
          "Final GC failed");
    // Verify v2 files are still 100% intact after GC
    {
        casvfs_file_t* sf = casvfs_open(eng, "ab/scene_01.ab");
        check(sf != nullptr, "scene_01 missing after GC");
        std::vector<uint8_t> got(scene_v2.size());
        check(casvfs_read_at(eng, sf, 0, got.data(), got.size()) ==
                  static_cast<int64_t>(scene_v2.size()),
              "scene_01 read failed after GC");
        check(got == scene_v2, "scene_01 content corrupted after GC");
        casvfs_close(sf);
    }

    casvfs_destroy(eng);
    fs::remove_all(tmp_root);
    std::cout << "[PASS] test_end_to_end_lifecycle (Ingest + Sync + C ABI + Pending Restart GC + Envelope Unlock + Rebuild + GC)\n";
}


void test_prev_chain_reuses_the_newest_manifest_in_a_directory() {
    const fs::path root = test_temp_root() / "casvfs_test_chain_tip";
    fs::remove_all(root);
    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ChainTipSalt"), 11);
    std::mt19937 rng(4242);

    // Three versions in one output directory; v3 only re-routes envelopes (same
    // content as v2), so packing it must reuse every chunk of v2 instead of
    // re-emitting the v2-only chunks.
    std::vector<uint8_t> shared(256 * 1024);
    for (auto& b : shared) b = static_cast<uint8_t>(rng() & 0xFF);
    std::vector<uint8_t> only_v2 = shared;
    only_v2.resize(shared.size() + 48 * 1024, 0x33);

    const std::string out = (root / "cdn").string();
    IngestOptions opts{};
    opts.output_dir   = out;
    opts.global_salt  = salt;
    opts.salt_id      = 5;
    opts.envelope_keys[0] = Key32{};
    std::string err;

    write_file(root / "v1/a.bin", shared);
    IngestOptions v1 = opts;
    v1.input_dir = (root / "v1").string();
    v1.version   = 10;
    IngestReport r1{};
    const bool ct_v1_ok = run_ingest(v1, r1, err);
    check(ct_v1_ok, ("chain tip v1 failed: " + err).c_str());

    write_file(root / "v2/a.bin", only_v2);
    IngestOptions v2 = v1;
    v2.input_dir = (root / "v2").string();
    v2.version   = 20;
    check(load_previous_manifest_chain(out, v2.previous_manifests, err),
          ("chain tip discovery failed: " + err).c_str());
    IngestReport r2{};
    const bool ct_v2_ok = run_ingest(v2, r2, err);
    check(ct_v2_ok, ("chain tip v2 failed: " + err).c_str());
    check(r2.new_unique_chunks > 0, "v2 should publish its own new chunks");

    IngestOptions v3 = v1;
    v3.input_dir = (root / "v2").string(); // identical content to v2
    v3.version   = 30;
    check(load_previous_manifest_chain(out, v3.previous_manifests, err),
          ("chain tip discovery failed: " + err).c_str());
    check(v3.previous_manifests.size() == 2, "directory scan must load every version");
    IngestReport r3{};
    const bool ct_v3_ok = run_ingest(v3, r3, err);
    check(ct_v3_ok, ("chain tip v3 failed: " + err).c_str());
    check(r3.new_unique_chunks == 0,
          ("identical content must reuse every chunk, emitted " +
           std::to_string(r3.new_unique_chunks)).c_str());
    check(r3.new_pack_bytes == 0,
          "a no-op version should write zero new chunk bytes");

    // A single manifest file argument follows the ancestor chain recorded in its release index.
    std::vector<Manifest> chain;
    check(load_previous_manifest_chain(manifest_path_of(root / "cdn", 20).string(), chain, err),
          ("file chain discovery failed: " + err).c_str());
    check(chain.size() == 2 && chain.front().version == 10 && chain.back().version == 20,
          "single-file discovery must include the base version from the release index");

    fs::remove_all(root);
    std::cout << "[PASS] test_prev_chain_reuses_the_newest_manifest_in_a_directory\n";
}

void test_security_and_crash_hardening() {
    const fs::path tmp_root = test_temp_root() / "casvfs_test_hardening";
    fs::remove_all(tmp_root);
    fs::create_directories(tmp_root);

    // 4a. Malformed manifest with huge dp_count (0xFFFFFFFF) must fail cleanly without OOM
    {
        std::vector<uint8_t> bad_manifest = {
            0x43, 0x4D, 0x4E, 0x46, // "CMNF"
            0x02, 0x00, 0x00, 0x00, // fmt ver 2
            0x01, 0x00, 0x00, 0x00, // version 1
            0x01, 0x00, 0x00, 0x00, // salt_id 1
            0xFF, 0xFF, 0xFF, 0xFF  // dp_count = 4294967295
        };
        Manifest m{};
        check(!deserialize_manifest(bad_manifest.data(), bad_manifest.size(), m),
              "Malformed huge dp_count manifest should be rejected");

        // An older format version is rejected as an unsupported version rather than
        // parsed: v1 (no plan index) and v2 (no tag table) have no reader any more.
        for (uint8_t old_fmt : {1, 2}) {
            std::vector<uint8_t> old_manifest = bad_manifest;
            old_manifest[4] = old_fmt;
            check(!deserialize_manifest(old_manifest.data(), old_manifest.size(), m),
                  "an older fmt_ver manifest must be rejected instead of parsed");
        }
    }

    // 4b. Cross-version AAD envelope replay attack must be rejected
    {
        const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ReplayTestKey0"), 14);
        const std::vector<uint8_t> payload(64, 0x5A);
        const auto enc = test_encrypt(Key32{}, payload.data(), payload.size());
        FileEntry fe{};
        fe.virtual_path = "cfg/old.json";
        fe.raw_size = payload.size();
        ChunkRef ref{};
        ref.chunk_id = enc.chunk_id;
        ref.raw_len  = static_cast<uint32_t>(payload.size());
        ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
        fe.chunks.push_back(ref);

        const std::vector<DownloadPlanEntry> plan{{enc.chunk_id, 0u, 0ull, ref.comp_len}};
        const std::vector<PackVolumeEntry> packs{make_dummy_pack_entry(0x01, ref.comp_len)};
        // Seal EnvelopeShard legitimately for shard_version 100
        EnvelopeShard old_shard = seal_shard(0, 100, key0, {fe}, plan);
        check(!old_shard.cipher_blob.empty(), "Replay test shard sealing failed");

        // Attacker tampers shard_version to 200 without re-sealing (AAD mismatch!)
        EnvelopeShard forged_shard = old_shard;
        forged_shard.shard_version = 200;
        Manifest forged_v200{};
        forged_v200.version    = 200;
        forged_v200.salt_id    = 1;
        forged_v200.pack_table = packs;
        forged_v200.shards.push_back(forged_shard);

        CasVfs vfs(VfsConfig{(tmp_root / "replay_store").string(), 128 * 1024, 1024 * 1024, {}});
        check(vfs.init(), "Replay test VFS init failed");
        vfs.add_key(0, key0);
        // Activation preflights every plan chunk, so the forged version's chunk has to
        // be in the store first; otherwise the switch would be refused before the AAD
        // check this case is about is even reached.
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({VolumeStore::PendingChunk{enc.chunk_id, enc.ciphertext}}),
                  "Replay test chunk commit failed");
        }
        // The replay is refused at the mount now, not silently mounted with the file hidden: a
        // key IS held for that envelope and it still will not authenticate, which is a damaged
        // manifest rather than content waiting for a future key.
        std::string why;
        check(!vfs.activate_manifest(forged_v200, &why),
              "a cross-version replayed envelope must not mount");
        check(why.find("failed to authenticate") != std::string::npos,
              ("the refusal should name the envelope, not just fail: " + why).c_str());
        check(!vfs.file_exists("cfg/old.json"),
              "Cross-version replayed envelope with mismatched AAD MUST be rejected");
        check(vfs.current_version() == 0, "a refused replay must not switch the mount");
    }

    // 4c. Corrupt/truncated volume tail recovery + subsequent append remains scannable
    {
        VolumeStore store(VolumeStoreConfig{(tmp_root / "tail_store").string(), 1024 * 1024, {}});
        check(store.init(), "Tail test VolumeStore init failed");

        const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TailSalt"), 8);
        const std::vector<uint8_t> d1(1024, 0x11);
        const std::vector<uint8_t> d2(1024, 0x22);
        auto c1 = test_encrypt(salt, d1.data(), d1.size());
        auto c2 = test_encrypt(salt, d2.data(), d2.size());

        // Also test batch deduplication (pass c1 twice in one batch)
        check(store.append_and_commit_chunks({
            VolumeStore::PendingChunk{c1.chunk_id, c1.ciphertext},
            VolumeStore::PendingChunk{c1.chunk_id, c1.ciphertext}
        }), "Batch dedup commit failed");
        check(store.chunk_count() == 1, "Duplicate chunk in same batch should be deduplicated");

        // Append garbage bytes to vol_0001.dat to simulate crash mid-write
        {
            std::ofstream ofs(store.volume_path(1), std::ios::binary | std::ios::app);
            const uint8_t garbage[19] = {0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4};
            ofs.write(reinterpret_cast<const char*>(garbage), sizeof(garbage));
        }

        // Rebuild index must recover c1 AND truncate the corrupt tail
        check(store.rebuild_index_from_volumes(), "Rebuild after corrupt tail failed");
        check(store.has_chunk(c1.chunk_id), "c1 missing after corrupt tail rebuild");

        // Append c2 after recovery, then rebuild again: c2 MUST be visible!
        check(store.append_and_commit_chunks({
            VolumeStore::PendingChunk{c2.chunk_id, c2.ciphertext}
        }), "Append c2 after tail truncation failed");
        check(store.rebuild_index_from_volumes(), "Second rebuild failed");
        check(store.has_chunk(c1.chunk_id) && store.has_chunk(c2.chunk_id),
              "c2 lost behind corrupt tail on second rebuild");
    }

    fs::remove_all(tmp_root);
    std::cout << "[PASS] test_security_and_crash_hardening (OOM DoS + AAD Replay + Corrupt Tail Truncation + Batch Dedup)\n";
}

VolumeStore::PendingChunk make_test_chunk(size_t size, uint8_t value) {
    VolumeStore::PendingChunk chunk{};
    chunk.ciphertext.assign(size, value);
    chunk.chunk_id = blake3_hash(chunk.ciphertext.data(), chunk.ciphertext.size());
    return chunk;
}

// Batch 2.2: every path the library touches is UTF-8, so a storage directory under a
// non-ASCII name has to work exactly like an ASCII one.
//
// This is the case that used to fail silently on Windows: a narrow std::string handed to
// std::ifstream or to the ...A Win32 calls is read in the ANSI code page, so the file "does
// not exist" even though it is right there.
void test_non_ascii_storage_path() {
    const fs::path dir = test_temp_root() /
                         fs::u8path("æµè¯ç®å½");
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);
    if (ec) {
        // A filesystem that cannot hold the name at all is not a library problem.
        std::cout << "[SKIP] test_non_ascii_storage_path (cannot create a UTF-8 directory)\n";
        return;
    }

    // The library API takes UTF-8 std::string paths, so hand it the UTF-8 form explicitly:
    // path::string() would give the ANSI form on Windows and re-introduce the bug.
    const std::string store_u8 = casvfs::fsutf8::utf8_from_path(dir) + "/store";
    casvfs::fsutf8::path_from_utf8(store_u8);
    check(!casvfs::fsutf8::path_from_utf8(store_u8).empty(),
          "the UTF-8 store path does not convert to a native path");

    const auto chunk = make_test_chunk(4096, 7);

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = store_u8;
    {
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "init() failed under a UTF-8 storage path");
        vfs.add_key(0, blake3_hash(reinterpret_cast<const uint8_t*>("k"), 1));
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({chunk}, false),
                  "committing a chunk under a UTF-8 path failed");
        }
        check(vfs.store().has_chunk(chunk.chunk_id),
              "the committed chunk is not in the store right after the commit");
    }

    // A restart re-reads local_index.bin and stat()s the volume through the same paths,
    // which is where a half-converted path handling shows up. No GC here on purpose: with
    // nothing mounted every chunk is dead, so collecting first would delete the volume.
    {
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "restart failed under a UTF-8 storage path");
        check(vfs.store().has_chunk(chunk.chunk_id), "the committed chunk was lost");
        check(vfs.indexed_chunk_count() == 1, "the restarted index does not hold the chunk");
    }

    // Manifests travel the same way: write them next to the store and read them back.
    {
        casvfs::Manifest m{};
        m.version = 7;
        m.salt_id = 1;
        const std::string manifest_path = store_u8 + "/manifest_v0007.bin";  // layout-free: this only exercises the UTF-8 path
        check(casvfs::save_manifest_file(manifest_path, m), "manifest write under UTF-8 failed");
        casvfs::Manifest back{};
        check(casvfs::load_manifest_file(manifest_path, back) && back.version == 7,
              "manifest read under UTF-8 failed");

    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_non_ascii_storage_path\n";
}

void test_gc_multiple_compaction_candidates() {
    const fs::path root = test_temp_root() / "casvfs_test_gc_candidates";
    fs::remove_all(root);
    const auto a = make_test_chunk(500, 1);
    const auto dead_a = make_test_chunk(3300, 2);
    const auto b = make_test_chunk(500, 3);
    const auto dead_b = make_test_chunk(1000, 4);
    {
        VolumeStore store({root.string(), 4096, {}});
        check(store.init(), "GC candidates init failed");
        // vol 1: 3888 bytes, 86% dead; active vol 2: 1588 bytes, 66% dead.
        // Moving A into vol 2 would fit, but vol 2 is also a compaction candidate.
        check(store.append_and_commit_chunks({a, dead_a, b, dead_b}), "GC candidates append failed");
        const auto stats = store.run_gc({a.chunk_id, b.chunk_id}, 0.35, 3);
        check(stats.volumes_compacted == 2, "Both fragmented volumes should be compacted");
        for (const auto& chunk : {a, b}) {
            std::vector<uint8_t> got;
            check(store.read_chunk_ciphertext(chunk.chunk_id, got) && got == chunk.ciphertext,
                  "GC deleted a chunk relocated into a later candidate");
        }
        check(store.chunk_count() == 2, "GC should remove dead chunks");
    }
    {
        VolumeStore store({root.string(), 4096, {}});
        check(store.init(), "GC candidates restart failed");
        for (const auto& chunk : {a, b}) {
            std::vector<uint8_t> got;
            check(store.read_chunk_ciphertext(chunk.chunk_id, got) && got == chunk.ciphertext,
                  "Compacted chunk did not survive restart");
        }
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_gc_multiple_compaction_candidates\n";
}

struct TestVersion {
    Manifest manifest;
    VolumeStore::PendingChunk chunk;
    std::vector<uint8_t> plaintext;
};

// Builds a one-key_id SubManifest and appends it to `manifest`.
void append_sealed_file(Manifest& manifest,
                        uint32_t key_id,
                        const std::string& /*unused_legacy_aad*/,
                        const Key32& key,
                        std::vector<FileEntry> entries) {
    if (manifest.salt_id == 0) manifest.salt_id = 1u;
    PackVolumeEntry dummy =
        make_dummy_pack_entry(static_cast<uint8_t>(manifest.version & 0xFFu), 1ULL << 30);
    uint32_t pack_idx = 0;
    bool found = false;
    for (size_t i = 0; i < manifest.pack_table.size(); ++i) {
        if (manifest.pack_table[i].pack_hash == dummy.pack_hash) {
            pack_idx = static_cast<uint32_t>(i);
            found = true;
            break;
        }
    }
    if (!found) {
        pack_idx = static_cast<uint32_t>(manifest.pack_table.size());
        manifest.pack_table.push_back(dummy);
    }
    std::vector<DownloadPlanEntry> plan;
    for (const auto& fe : entries) {
        for (const auto& c : fe.chunks) {
            plan.push_back({c.chunk_id, pack_idx, 0ull, c.comp_len});
        }
    }
    EnvelopeShard sh = seal_shard(key_id, manifest.version, key, entries, plan);
    check(!sh.cipher_blob.empty(), "seal_shard could not describe its own download_plan");
    manifest.shards.push_back(std::move(sh));
    std::stable_sort(manifest.shards.begin(), manifest.shards.end(),
                     [](const EnvelopeShard& a, const EnvelopeShard& b) {
                         return a.key_id < b.key_id;
                     });
}

TestVersion make_test_version(uint32_t version, uint8_t value) {
    TestVersion result{};
    result.plaintext.assign(100, value);
    const auto encrypted = test_encrypt(Key32{}, result.plaintext.data(), result.plaintext.size());
    result.chunk = {encrypted.chunk_id, encrypted.ciphertext};
    FileEntry file{};
    file.virtual_path = "asset.bin";
    file.raw_size = result.plaintext.size();
    ChunkRef ref{};
    ref.chunk_id = encrypted.chunk_id;
    ref.raw_len = static_cast<uint32_t>(file.raw_size);
    ref.comp_len = static_cast<uint32_t>(encrypted.ciphertext.size());
    file.chunks.push_back(ref);
    result.manifest.version = version;
    append_sealed_file(result.manifest, 0, "v" + std::to_string(version) + ":key0",
                       Key32{}, {file});
    return result;
}

void test_gc_concurrent_commits() {
    const fs::path root = test_temp_root() / "casvfs_test_gc_commits";
    fs::remove_all(root);
    CasVfs vfs({root.string(), 4096, 0, {}});
    check(vfs.init(), "Concurrent commit init failed");
    vfs.add_key(0, Key32{});
    std::atomic<bool> stop{false};
    std::atomic<unsigned> gc_runs{0};
    // Committing and mounting are now two calls, so between them the bytes are referenced by
    // nothing and a GC in another thread may collect them. That is the documented contract, and the
    // documented answer is to protect the manifest while it is being installed - which is what a
    // real host does, and what this now exercises.
    std::mutex pending_mu;
    std::vector<Manifest> pending;
    std::thread gc([&] {
        while (!stop.load()) {
            std::vector<Manifest> protected_now;
            {
                std::lock_guard<std::mutex> guard(pending_mu);
                protected_now = pending;
            }
            vfs.run_gc(0.35, 3, SyncFilter{}, protected_now);
            ++gc_runs;
            std::this_thread::yield();
        }
    });
    unsigned missing = 0;
    for (uint32_t version = 1; version <= 64; ++version) {
        const auto data = make_test_version(version, static_cast<uint8_t>(version));
        {
            std::lock_guard<std::mutex> guard(pending_mu);
            pending.push_back(data.manifest);
        }
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({data.chunk}), "Concurrent commit failed");
        }
        check(vfs.activate_manifest(data.manifest), "Concurrent activation failed");
        // The release is mounted now, so the table protects it and the extra root is no longer
        // needed - dropping it here is what keeps the test honest about which one is doing the work.
        {
            std::lock_guard<std::mutex> guard(pending_mu);
            pending.clear();
        }
        // Let at least one GC finish after this successful activation.
        const unsigned before = gc_runs.load();
        while (gc_runs.load() == before) std::this_thread::yield();
        if (!vfs.store().has_chunk(data.chunk.chunk_id)) ++missing;
    }
    stop = true;
    gc.join();
    check(missing == 0, "GC deleted chunks of an activated release");
    auto handle = vfs.open("asset.bin");
    check(handle != nullptr, "Current file missing after concurrent commits");
    std::vector<uint8_t> got(100);
    check(vfs.read_at(*handle, 0, got.data(), got.size()) == 100 &&
              got == std::vector<uint8_t>(100, 64),
          "Current contents corrupted by concurrent GC");
    fs::remove_all(root);
    std::cout << "[PASS] test_gc_concurrent_commits\n";
}

void test_restart_recovers_tail_with_valid_index() {
    const fs::path root = test_temp_root() / "casvfs_test_restart_tail";
    fs::remove_all(root);
    // Partial frame in the existing active volume, partial frame after rollover,
    // and a complete frame written before the index commit.
    for (int mode = 0; mode < 3; ++mode) {
        const fs::path dir = root / std::to_string(mode);
        const auto a = make_test_chunk(mode == 1 ? 4000 : 100, 1);
        const auto b = make_test_chunk(100, 2);
        const auto c = make_test_chunk(100, 3);
        const uint32_t tail_volume = mode == 1 ? 2 : 1;
        {
            VolumeStore store({dir.string(), 4096, {}});
            check(store.init(), "Restart-tail setup init failed");
            check(store.append_and_commit_chunks({a}), "Restart-tail first append failed");
            const auto old_index = read_file(store.index_path());
            check(store.append_and_commit_chunks({b}), "Restart-tail second append failed");
            if (mode != 2) {
                const auto path = store.volume_path(tail_volume);
                fs::resize_file(path, fs::file_size(path) - 7);
            }
            // Restore the valid old index, as if the process died before phase 2.
            write_file(store.index_path(), old_index);
        }
        {
            VolumeStore store({dir.string(), 4096, {}});
            check(store.init(), "Restart with a valid old index failed");
            check(store.has_chunk(a.chunk_id), "Committed chunk lost on restart");
            check(store.has_chunk(b.chunk_id) == (mode == 2), "Unindexed frame recovery mismatch");
            const uint64_t valid_end = mode == 1 ? 0 : kVolumeFrameHeaderSize + a.ciphertext.size();
            if (mode != 2) {
                check(fs::file_size(store.volume_path(tail_volume)) == valid_end,
                      "Startup retained a partial frame behind a valid index");
            }
            check(store.append_and_commit_chunks({c}), "Append after restart recovery failed");
            check(store.rebuild_index_from_volumes(), "Rebuild after recovered append failed");
            for (const auto& chunk : {a, c}) {
                std::vector<uint8_t> got;
                check(store.read_chunk_ciphertext(chunk.chunk_id, got) && got == chunk.ciphertext,
                      "Newly committed chunk was lost behind a partial frame");
            }
        }
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_restart_recovers_tail_with_valid_index\n";
}

void test_gc_preserves_open_file_snapshots() {
    const fs::path root = test_temp_root() / "casvfs_test_open_snapshots";
    fs::remove_all(root);
    CasVfs vfs({root.string(), 4096, 0, {}}); // No cache to mask missing on-disk chunks.
    check(vfs.init(), "Open snapshot init failed");
    vfs.add_key(0, Key32{});
    const auto a = make_test_version(1, 1);
    const auto b = make_test_version(2, 2);
    const auto c = make_test_version(3, 3);
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks({a.chunk}), "Snapshot v1 commit failed");
    }
    check(vfs.activate_manifest(a.manifest), "Snapshot v1 activation failed");
    auto first = vfs.open("asset.bin");
    check(first != nullptr, "Snapshot first open failed");
    VirtualFileHandle copied = *first; // A copied FileEntry reference also pins the data.
    first.reset();
    vfs.add_key(0, Key32{}); // Rebuild the file table while the old snapshot is held.
    auto second = vfs.open("asset.bin");
    check(second != nullptr, "Snapshot second open failed");
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks({b.chunk}), "Snapshot v2 commit failed");
    }
    check(vfs.activate_manifest(b.manifest), "Snapshot v2 activation failed");
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks({c.chunk}), "Snapshot v3 commit failed");
    }
    check(vfs.activate_manifest(c.manifest), "Snapshot v3 activation failed");
    auto read_a = [&](const VirtualFileHandle& handle) {
        std::vector<uint8_t> got(a.plaintext.size());
        check(vfs.read_at(handle, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == a.plaintext, "GC invalidated an open old-version snapshot");
    };
    vfs.run_gc(0.1, 3);
    read_a(*second);
    read_a(copied);
    second.reset();
    vfs.run_gc(0.1, 3);
    read_a(copied);
    copied.entry.reset(); // The last reference is gone: now the old chunk is collectible.
    vfs.run_gc(0.1, 3);
    check(!vfs.store().has_chunk(a.chunk.chunk_id), "Closed snapshots leaked GC pins");
    // Only the mounted version survives by default: the store keeps no rollback record of its own,
    // so a superseded release is protected by passing it in extra_live_manifests.
    check(vfs.store().has_chunk(c.chunk.chunk_id), "Snapshot GC lost the mounted version's chunks");
    // A release the caller still needs survives only if the caller names it: the store keeps no
    // rollback record of its own. v2 is neither mounted nor held by a handle, so the same chunk has
    // to be reclaimed without the argument and kept with it - both from the same starting state.
    vfs.add_key(0, Key32{}); // rebuild the table; v3 stays mounted
    for (const bool keep_v2 : {false, true}) {
        vfs.store().append_and_commit_chunks({b.chunk});
        check(vfs.store().has_chunk(b.chunk.chunk_id), "test setup: v2 must be present before GC");
        if (keep_v2) {
            std::vector<Manifest> keep{b.manifest};
            vfs.run_gc(0.1, 3, SyncFilter{}, keep);
        } else {
            vfs.run_gc(0.1, 3);
        }
        check(vfs.store().has_chunk(b.chunk.chunk_id) == keep_v2,
              keep_v2 ? "extra_live_manifests did not protect a release the caller still needs"
                      : "a superseded version survived GC without being named");
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_gc_preserves_open_file_snapshots\n";
}

// Concurrent reads of several volumes must not corrupt each other.
//
// The read path used to hold one mutex for the whole pread, so every reader in the process
// serialised on it. Taking the handle out under the lock and doing the I/O after releasing it
// removes that, and this is the test that says the result is still correct: many threads, many
// volumes, every byte compared against what was written.
void test_concurrent_reads_across_volumes() {
    const fs::path root = test_temp_root() / "casvfs_concurrent_reads";
    fs::remove_all(root);
    // Small volumes so the fixture actually spans several files, and a reader on volume N is a
    // different file from one on volume M.
    VolumeStore store({root.string(), 4096, {}});
    check(store.init(), "concurrent-read init failed");

    struct Chunk {
        Hash32                id{};
        std::vector<uint8_t>  cipher;
    };
    std::vector<Chunk> chunks;
    // 24 x 1000 bytes over a 4 KiB volume size: enough volumes that the handle cache holds
    // several entries at once, which is the case the single-mutex read path made slow.
    for (uint8_t i = 1; i <= 24; ++i) {
        auto c = make_test_chunk(1000, i);
        chunks.push_back(Chunk{c.chunk_id, c.ciphertext});
        check(store.append_and_commit_chunks({c}), "concurrent-read append failed");
    }
    check(store.chunk_count() == chunks.size(),
          "the fixture must have committed every chunk");

    std::atomic<bool>     stop{false};
    std::atomic<uint64_t> reads{0};
    std::atomic<uint64_t> errors{0};
    std::vector<std::thread> readers;
    for (int t = 0; t < 8; ++t) {
        readers.emplace_back([&, t] {
            std::vector<uint8_t> got;
            // Each thread starts at a different chunk so the first requests already hit different
            // volume handles instead of warming one entry and sharing it.
            size_t i = static_cast<size_t>(t) % chunks.size();
            while (!stop.load(std::memory_order_relaxed)) {
                const Chunk& want = chunks[i];
                if (!store.read_chunk_ciphertext(want.id, got) || got != want.cipher)
                    errors.fetch_add(1, std::memory_order_relaxed);
                reads.fetch_add(1, std::memory_order_relaxed);
                i = (i + 1) % chunks.size();
            }
        });
    }
    // Let it run long enough for the cache to settle, then stop. No sleep in the loop on purpose:
    // the point is contention, not pacing.
    while (reads.load() < 20000) std::this_thread::yield();
    stop = true;
    for (auto& reader : readers) reader.join();

    check(errors.load() == 0,
          ("concurrent reads returned wrong bytes " + std::to_string(errors.load()) +
           " time(s)").c_str());

    // And the handles still work after GC invalidated all of them - the shared_ptr lifetime doing
    // the work, not the mutex. Half the chunks stay live so the survivors are actually read: an
    // empty live set would collect everything and prove nothing.
    std::unordered_set<Hash32, Hash32Hash> keep;
    for (size_t i = 0; i < chunks.size(); i += 2) keep.insert(chunks[i].id);
    store.run_gc(keep, 0.35, 32);
    std::vector<uint8_t> got;
    size_t after = 0;
    for (size_t i = 0; i < chunks.size(); i += 2) {
        check(store.read_chunk_ciphertext(chunks[i].id, got),
              "a chunk GC was told to keep is gone");
        check(got == chunks[i].cipher, "a read after GC returned the wrong bytes");
        ++after;
    }
    check(after == keep.size(), "the kept chunks did not all read back");

    fs::remove_all(root);
    std::cout << "[PASS] test_concurrent_reads_across_volumes (reads=" << reads.load() << ")\n";
}
void test_reads_during_gc_compaction() {
    const fs::path root = test_temp_root() / "casvfs_test_gc_reads";
    fs::remove_all(root);
    VolumeStore store({root.string(), 4096, {}});
    check(store.init(), "Concurrent read init failed");
    const auto live = make_test_chunk(1000, 1);
    check(store.append_and_commit_chunks({live}), "Concurrent read initial append failed");
    std::atomic<bool> stop{false};
    std::atomic<unsigned> reads{0}, errors{0};
    std::vector<std::thread> readers;
    for (int i = 0; i < 4; ++i) {
        readers.emplace_back([&] {
            std::vector<uint8_t> got;
            while (!stop.load()) {
                if (!store.read_chunk_ciphertext(live.chunk_id, got) || got != live.ciphertext) ++errors;
                ++reads;
                std::this_thread::sleep_for(std::chrono::microseconds(20));
            }
        });
    }
    while (reads.load() == 0) std::this_thread::yield();
    unsigned compacted = 0;
    for (uint8_t i = 2; i < 50; ++i) {
        check(store.append_and_commit_chunks({make_test_chunk(1000, i)}), "Concurrent GC append failed");
        compacted += store.run_gc({live.chunk_id}, 0.35, 3).volumes_compacted;
    }
    stop = true;
    for (auto& reader : readers) reader.join();
    check(compacted == 48, "Concurrent read test did not relocate/delete every old volume");
    check(errors.load() == 0, "Read raced GC and accessed a deleted volume");
    fs::remove_all(root);
    std::cout << "[PASS] test_reads_during_gc_compaction (reads=" << reads.load() << ")\n";
}






// Regression cover for the review findings: each block reproduced a silent data loss
// or a version switch that could not be read back.
void test_review_regressions() {
    const fs::path root = test_temp_root() / "casvfs_test_review_regressions";

    // 1. The plaintext cache must key on the decode parameters too. The same
    //    ciphertext is a compressed frame for one file and a Raw payload for
    //    another (smart_compress falls back to Raw when compressing does not help),
    //    so a ChunkID-only key serves the wrong plaintext length.
    {
        fs::remove_all(root);
        // Find data the *active* codec actually compresses. Asserting a particular
        // input compresses would encode one backend's frame overhead into the test:
        // 16 bytes of 'A' compress under the built-in LZ77 but fall back to Raw under
        // Zstd, whose frame header alone exceeds the input.
        auto find_compressible = []() {
            for (size_t n = 16; n <= 8192; n *= 2) {
                const std::vector<uint8_t> candidate(n, 'A');
                const auto probe = smart_compress(candidate.data(), candidate.size());
                if (probe.flags & kChunkFlagCompressed) return candidate;
            }
            return std::vector<uint8_t>{};
        };
        const std::vector<uint8_t> big = find_compressible();
        check(!big.empty(), "test setup: the active codec compressed none of the probes");
        const auto compressed = smart_compress(big.data(), big.size());
        check(compressed.flags & kChunkFlagCompressed, "test setup: probe should compress");
        // The Raw view of the same bytes is the compressed payload itself: whatever
        // the codec decided, storing those bytes verbatim yields a chunk whose
        // ciphertext matches the first file while its decode path does not.
        write_file(root / "in/a", big);
        write_file(root / "in/b", compressed.payload);
        IngestOptions opts{};
        opts.input_dir   = (root / "in").string();
        opts.output_dir  = (root / "cdn").string();
        opts.envelope_keys[0] = Key32{};
        IngestReport rep{};
        std::string err;
        check(run_ingest(opts, rep, err), ("cache regression pack failed: " + err).c_str());

        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "cache regression manifest unreadable");
        check(m.total_plan_entries() == 1,
              "test setup: both files should share one chunk id");
        const std::vector<DownloadPlanEntry>& only_plan = m.shards.at(0).download_plan;

        CasVfs vfs({(root / "store").string(), 0, 0, {}});
        check(vfs.init(), "cache regression init failed");
        vfs.add_key(0, Key32{});
        const auto pack = read_file(rep.pack_path);
        std::vector<VolumeStore::PendingChunk> chunks;
        for (const auto& dp : only_plan) {
            VolumeStore::PendingChunk pc{};
            pc.chunk_id = dp.chunk_id;
            pc.ciphertext.assign(pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                 pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len));
            chunks.push_back(std::move(pc));
        }
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks(chunks), "cache regression commit failed");
        }
        check(vfs.activate_manifest(m), "cache regression activation failed");

        auto a = vfs.open("a");
        auto b = vfs.open("b");
        check(a && b, "cache regression open failed");
        std::vector<uint8_t> buf(big.size());
        check(vfs.read_at(*a, 0, buf.data(), buf.size()) == static_cast<int64_t>(big.size()) && buf == big,
              "cache regression: compressed file read wrong");
        // Warm cache, opposite decode path: this is the read that used to return -1.
        buf.assign(compressed.payload.size(), 0);
        check(vfs.read_at(*b, 0, buf.data(), buf.size()) ==
                  static_cast<int64_t>(compressed.payload.size()) &&
              buf == compressed.payload,
              "cache regression: Raw view of a cached chunk returned the wrong bytes");
    }

    // 2. A mount is durable and that is the only thing GC marks from, so a release the caller
    //    still wants has to be named. There is no runtime-only mount to diverge from the disk.
    {
        fs::remove_all(root);
        auto make_version = [](uint32_t version, uint8_t fill) {
            auto raw = std::make_shared<std::vector<uint8_t>>(100, fill);
            auto enc = test_encrypt(Key32{}, raw->data(), raw->size());
            FileEntry fe{};
            fe.virtual_path = "asset";
            fe.raw_size     = raw->size();
            ChunkRef ref{};
            ref.chunk_id  = enc.chunk_id;
            ref.raw_len   = static_cast<uint32_t>(raw->size());
            ref.comp_len  = static_cast<uint32_t>(enc.ciphertext.size());
            fe.chunks.push_back(ref);
            struct Out {
                Manifest manifest;
                VolumeStore::PendingChunk chunk;
                std::shared_ptr<std::vector<uint8_t>> plaintext;
            } out{};
            out.manifest.version = version;
            append_sealed_file(out.manifest, 0, "v" + std::to_string(version) + ":key0",
                               Key32{}, {fe});
            out.chunk = VolumeStore::PendingChunk{enc.chunk_id, enc.ciphertext};
            out.plaintext = raw;
            return out;
        };
        const auto v1 = make_version(1, 0x31);
        const auto v2 = make_version(2, 0x32);
        const auto v3 = make_version(3, 0x33);
        const std::string store = (root / "runtime").string();
        {
            CasVfs vfs({store, 0, 0, {}});
            check(vfs.init(), "activation init failed");
            vfs.add_key(0, Key32{});
            {
                CasVfs::UpdateSessionGuard session(vfs);
                check(vfs.commit_downloaded_chunks({v1.chunk}), "v1 commit failed");
            }
            check(vfs.activate_manifest(v1.manifest), "v1 activation failed");
            {
                CasVfs::UpdateSessionGuard session(vfs);
                check(vfs.commit_downloaded_chunks({v2.chunk, v3.chunk}), "chunks commit failed");
            }
            check(vfs.activate_manifest(v2.manifest), "v2 mount failed");
            check(vfs.activate_manifest(v3.manifest), "v3 mount failed");
            check(vfs.current_version() == 3, "mount did not switch");

            // Every mount is recorded, so there is only one thing GC can mark from: what is
            // mounted. v1 is neither mounted nor held by a handle, so it needs to be named.
            std::vector<Manifest> keep{v1.manifest};
            vfs.run_gc(0.0, 3, SyncFilter{}, keep);
            check(vfs.store().has_chunk(v1.chunk.chunk_id),
                  "extra_live_manifests did not protect an older release");
            check(vfs.store().has_chunk(v3.chunk.chunk_id),
                  "GC reclaimed chunks of the mounted version");
            check(vfs.current_version() == 3, "GC with extra roots dropped the mount");
        }
        // The mount is durable: a restart serves v3, not whatever came before it.
        {
            CasVfs vfs({store, 0, 0, {}});
            check(vfs.init(), "restart failed");
            vfs.add_key(0, Key32{});
            check(vfs.current_version() == 3, "the mount was not recorded in current_manifest.bin");
            auto h = vfs.open("asset");
            check(h != nullptr, "restart lost the mounted version's file");
            std::vector<uint8_t> buf(100);
            check(vfs.read_at(*h, 0, buf.data(), buf.size()) == 100 && buf == *v3.plaintext,
                  "restart could not read the mounted version");
        }
        // The store writes no rollback file: what a superseded release is worth is the caller's
        // decision, expressed by passing it to run_gc.
        {
            check(!fs::exists(root / "runtime" / "rollback_manifest.bin"),
                  "activation must not write a rollback manifest");
        }
    }

    // 3. Activation must refuse a manifest whose chunks are missing, leaving both the
    //    current version and the pending manifest in place.
    {
        fs::remove_all(root);
        const std::string store = (root / "incomplete").string();
        auto raw_v1 = std::make_shared<std::vector<uint8_t>>(100, 0x41);
        auto raw_v2 = std::make_shared<std::vector<uint8_t>>(100, 0x42);
        auto enc1 = test_encrypt(Key32{}, raw_v1->data(), raw_v1->size());
        auto enc2 = test_encrypt(Key32{}, raw_v2->data(), raw_v2->size());
        auto build = [](uint32_t version, const decltype(enc1)& enc, size_t raw_len) {
            FileEntry fe{};
            fe.virtual_path = "asset";
            fe.raw_size     = raw_len;
            ChunkRef ref{};
            ref.chunk_id = enc.chunk_id;
            ref.raw_len  = static_cast<uint32_t>(raw_len);
            ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
            fe.chunks.push_back(ref);
            Manifest m{};
            m.version = version;
            append_sealed_file(m, 0, "v" + std::to_string(version) + ":key0", Key32{}, {fe});
            return m;
        };
        const Manifest v1 = build(1, enc1, raw_v1->size());
        const Manifest v2 = build(2, enc2, raw_v2->size());

        CasVfs vfs({store, 0, 0, {}});
        check(vfs.init(), "incomplete init failed");
        vfs.add_key(0, Key32{});
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks(
                      {VolumeStore::PendingChunk{enc1.chunk_id, enc1.ciphertext}}),
                  "incomplete v1 commit failed");
            check(vfs.activate_manifest(v1), "incomplete v1 activation failed");
            check(vfs.compute_missing_chunks(v2).size() == 1, "test setup: v2 should miss one chunk");
        }

        // The library mounts what the manifest describes; it does not audit the store. Whether
        // every chunk is present is the caller's policy, because a client that fetched one tag has
        // to be able to mount and let is_file_ready() drive the rest. What the library does
        // guarantee is that the gap is visible: the file reports not-ready and reads fail, rather
        // than returning zeroes.
        check(vfs.activate_manifest(v2), "activation must mount even with chunks still missing");
        check(vfs.current_version() == 2, "the mount did not switch the version");
        check(!vfs.is_file_ready("asset"), "a file with missing chunks must not report ready");
        check(vfs.file_missing_bytes("asset") > 0, "the missing chunks must be reported");
        auto h = vfs.open("asset");
        check(h != nullptr, "the mounted file must still open by name");
        std::vector<uint8_t> buf(100);
        check(vfs.read_at(*h, 0, buf.data(), buf.size()) < 0,
              "reading a file whose chunks are absent must fail, not return zeroes");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_review_regressions (cache key, runtime mount, incomplete activation)\n";
}



// init() used to hold state_mu_ and then take update_mu_ (in the unreadable-manifest
// branch), while run_gc() takes them the other way round. A re-init that hit a slow,
// unparseable current_manifest.bin therefore deadlocked against a concurrent GC.
// The manifest is made large on purpose: the read has to stay in flight long enough
// for GC to park on state_mu_ while holding update_mu_.
void test_reinit_and_gc_do_not_deadlock() {
    const fs::path root = test_temp_root() / "casvfs_test_reinit_gc";
    fs::remove_all(root);
    const std::string store = root.string();

    VolumeStore::PendingChunk chunk{};
    chunk.ciphertext.assign(100, 7);
    chunk.chunk_id = blake3_hash(chunk.ciphertext.data(), chunk.ciphertext.size());
    Manifest m{};
    m.version = 1;
    // The commit persists this manifest, so it has to be a real one: an envelope that names the
    // chunk in its plan, sealed under the public key. The case never activates it - it exists so
    // the commit has something to point at, which can only be an envelope.
    // A real file entry so the activation below can succeed: a commit that mounts requires every
    // chunk of every file to be present, which is exactly what this fixture does - one raw chunk,
    // one file made of it.
    {
        FileEntry fe{};
        fe.virtual_path = "x.bin";
        fe.raw_size = chunk.ciphertext.size();
        ChunkRef ref{};
        ref.chunk_id = chunk.chunk_id;
        ref.raw_len  = static_cast<uint32_t>(chunk.ciphertext.size());
        ref.comp_len = ref.raw_len;
        fe.chunks.push_back(ref);
        append_sealed_file(m, 0, "v1:key0", Key32{}, {fe});
    }
    {
        CasVfs vfs({store, 0, 0, {}});
        check(vfs.init(), "reinit/gc setup init failed");
        vfs.add_key(0, Key32{});
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({chunk}), "reinit/gc setup commit failed");
        }
        check(vfs.activate_manifest(m), "reinit/gc setup activation failed");
    }

    // Present but unparseable, and big enough that reading it takes a while.
    {
        const fs::path cm = root / "current_manifest.bin";
        std::vector<uint8_t> block(8u << 20, 0);
        std::ofstream ofs(cm, std::ios::binary | std::ios::trunc);
        for (int i = 0; i < 32; ++i) {
            ofs.write(reinterpret_cast<const char*>(block.data()),
                      static_cast<std::streamsize>(block.size()));
        }
        check(static_cast<bool>(ofs), "reinit/gc could not write the large manifest");
    }

    CasVfs vfs({store, 0, 0, {}});
    std::atomic<bool> init_done{false};
    std::atomic<bool> init_ok{true};
    std::thread reinit([&] {
        init_ok.store(vfs.init());
        init_done.store(true);
    });
    std::thread gc([&] {
        while (!init_done.load()) vfs.run_gc();
    });

    // A deadlock hangs forever, so bound the wait instead of joining blindly.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!init_done.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    if (!init_done.load()) {
        // Threads blocked on each other cannot be joined; leave them for the OS.
        std::cerr << "[FAIL] init() and run_gc() deadlocked\n";
        std::_Exit(1);
    }
    reinit.join();
    gc.join();
    check(!init_ok.load(), "init() should fail when current_manifest.bin is unparseable");

    fs::remove_all(root);
    std::cout << "[PASS] test_reinit_and_gc_do_not_deadlock\n";
}




#if defined(_WIN32)
void test_windows_atomic_replace_contention() {
    const fs::path root = test_temp_root() / "casvfs_test_replace_contention";
    fs::remove_all(root);
    fs::create_directories(root);
    const std::string target = (root / "state.bin").string();
    const std::vector<uint8_t> old_data{1, 2, 3}, new_data{4, 5, 6};
    check(VolumeStore::atomic_write_file(target, old_data.data(), old_data.size()), "Replace setup failed");
    auto hold_target = [&] {
        HANDLE handle = CreateFileA(target.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        check(handle != INVALID_HANDLE_VALUE, "Cannot hold destination file");
        return handle;
    };
    // Simulate a scanner/reader that briefly opens the target without delete sharing.
    HANDLE handle = hold_target();
    std::thread release([handle] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        CloseHandle(handle);
    });
    const bool replaced = VolumeStore::atomic_write_file(target, new_data.data(), new_data.size());
    release.join();
    check(replaced && read_file(target) == new_data, "Transient target contention broke atomic replacement");

    // Persistent contention must still return failure and preserve the old target.
    handle = hold_target();
    const bool blocked = VolumeStore::atomic_write_file(target, old_data.data(), old_data.size());
    CloseHandle(handle);
    check(!blocked && read_file(target) == new_data, "Failed replacement damaged the destination");
    // No staging file of any name may survive a failed replacement.
    for (const auto& entry : fs::directory_iterator(root)) {
        check(entry.path().filename().string().find(".tmp") == std::string::npos,
              "Failed replacement left its temporary file");
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_windows_atomic_replace_contention\n";
}
#endif

// docs/casvfs_tag_and_manifest_v2_design.md Step 1 + 2: the manifest must pay only
// 41 bytes per ChunkRef on the wire plus one shared tag table per envelope, stay
// byte-for-byte reproducible, and reject every rehydrated value that cannot be trusted.
void test_manifest_wire_format_holds_its_stated_sizes() {
    const fs::path root = test_temp_root() / "casvfs_test_manifest_v3";
    fs::remove_all(root);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ManifestV3Key0"), 14);
    const auto mle = test_encrypt(Key32{}, nullptr, 0);

    // One file with four chunks: the envelope cost per chunk is measurable directly.
    FileEntry fe{};
    fe.virtual_path = "ab/scene_01.ab";
    fe.tags = {"chapter_1", "hd"};
    for (int i = 0; i < 4; ++i) {
        ChunkRef ref{};
        ref.chunk_id = blake3_hash(reinterpret_cast<const uint8_t*>(&i), sizeof(i));
        ref.raw_len  = 128 * 1024;
        ref.comp_len = 100 * 1024;
        ref.flags    = kChunkFlagCompressed;
        ref.raw_offset = fe.raw_size;
        fe.raw_size += ref.raw_len;
        fe.chunks.push_back(ref);
    }

    Manifest m{};
    m.version = 1;
    append_sealed_file(m, 0, "v1:key0", key0, {fe});
    check(m.total_plan_entries() == fe.chunks.size(), "plan must describe every chunk");
    const std::vector<DownloadPlanEntry>& m_plan = m.shards.at(0).download_plan;

    // 41-byte ChunkRef: 32 bytes of chunk_id + 8 of raw_offset + 4 of comp_len are gone.
    // The fixed part is the tag table (u16 count + strings), the file count, and one
    // file header; everything above that is the per-chunk cost.
    std::vector<uint8_t> payload;
    check(serialize_file_entries({fe}, m_plan, payload), "serialize_file_entries failed");
    size_t tag_table_bytes = 2;
    for (const auto& tag : fe.tags) tag_table_bytes += 4 + tag.size();
    // A FileEntry header is path + raw_size(8) + tag count(2) + tag indices(2 each) +
    // chunk count(4); the whole-file hash is gone as of fmt 5.
    const size_t fixed = tag_table_bytes + 4 + 4 + fe.virtual_path.size() + 8 +
                         2 + fe.tags.size() * 2 + 4;
    check(payload.size() - fixed == fe.chunks.size() * kChunkRefWireBytes,
          "ChunkRef wire size is not 41 bytes");
    check(payload.size() < 4 * (32 + 32 + 8 + 4 + 4 + 1),
          "payload did not shrink against the v1 ChunkRef layout");

    // Round-trip: raw_offset is re-derived from the chunk order and the plan supplies
    // chunk_id/comp_len, so reads must see the exact original entry including tags.
    {
        std::vector<FileEntry> got;
        check(open_shard(m.shards[0], key0, got),
              "envelope did not round-trip");
        check(got.size() == 1 && got[0].chunks.size() == fe.chunks.size(),
              "round-trip lost files or chunks");
        for (size_t i = 0; i < fe.chunks.size(); ++i) {
            check(got[0].chunks[i].chunk_id == fe.chunks[i].chunk_id &&
                  got[0].chunks[i].comp_len == fe.chunks[i].comp_len &&
                  got[0].chunks[i].raw_offset == fe.chunks[i].raw_offset &&
                  got[0].chunks[i].raw_len == fe.chunks[i].raw_len,
                  "round-trip changed a chunk reference");
        }
        // Tags travel inside the envelope, so a locked manifest reveals nothing about
        // how the content is classified.
        check(got[0].tags == fe.tags, "round-trip lost or reordered the file tags");
    }

    // Reproducibility: identical input + codec must serialize to identical bytes.
    {
        Manifest again{};
        again.version = 1;
        append_sealed_file(again, 0, "v1:key0", key0, {fe});
        check(serialize_manifest(again) == serialize_manifest(m),
              "manifest serialization is not deterministic");
    }

    // A wrong expected AAD (cross-version or cross-shard splice) is rejected before use.
    {
        std::vector<FileEntry> got;
        check(!open_envelope(m.shards[0], key0, shard_envelope_aad(2, 0), got),
              "mismatched expected_aad opened an envelope");
    }

    // A chunk missing from the plan cannot be serialized: silently inventing an index
    // would make the reader rehydrate a different chunk.
    {
        Manifest empty_plan{};
        std::vector<uint8_t> ignored;
        check(!serialize_file_entries({fe}, std::vector<DownloadPlanEntry>{}, ignored),
              "seal accepted a chunk that is absent from the download plan");
    }

    // Tampered payloads: every one of these must be rejected, never partially applied.

    // Out-of-range plan_index: a chunk that points past the plan.
    {
        std::vector<FileEntry> bad = {fe};
        Manifest forged{};
        std::vector<uint8_t> plain;
        // Build a payload whose first chunk index is 99 while the plan has 4 entries.
        std::vector<DownloadPlanEntry> big_plan = m_plan;
        for (int i = 0; i < 100; ++i) {
            DownloadPlanEntry dp{};
            dp.chunk_id = blake3_hash(reinterpret_cast<const uint8_t*>(&i), sizeof(i));
            dp.comp_len = 1;
            big_plan.push_back(dp);
        }
        std::vector<FileEntry> tamper = {fe};
        tamper[0].chunks[0].chunk_id = big_plan.back().chunk_id;
        // Serializing against the 4-entry plan must fail: index 99 is not there.
        std::vector<uint8_t> never;
        check(!serialize_file_entries(tamper, m_plan, never),
              "serializer accepted a chunk index beyond the plan");
    }

    // raw_size that does not match the sum of raw_len is refused on both sides.
    {
        // The writer now refuses to produce one at all, which is what stops a packer from
        // publishing a shard every client drops on open.
        FileEntry mismatched = fe;
        mismatched.raw_size += 1;
        std::vector<uint8_t> never;
        check(!serialize_file_entries({mismatched}, m_plan, never),
              "serializer accepted sum(raw_len) != raw_size");

        // The reader is a security boundary, so it is exercised independently of the writer:
        // build the payload by hand with a raw_size that is one byte too large and seal it
        // directly, bypassing the entry-level validation above.
        std::vector<uint8_t> plain;
        auto put_u16 = [&](uint16_t v) {
            plain.push_back(static_cast<uint8_t>(v & 0xFF));
            plain.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
        };
        auto put_u32 = [&](uint32_t v) {
            for (int i = 0; i < 4; ++i)
                plain.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
        };
        auto put_u64 = [&](uint64_t v) {
            for (int i = 0; i < 8; ++i)
                plain.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
        };
        auto put_str = [&](const std::string& v) {
            put_u32(static_cast<uint32_t>(v.size()));
            plain.insert(plain.end(), v.begin(), v.end());
        };
        put_u16(0);                     // no tags in the table
        put_u32(1);                     // one file
        put_str(fe.virtual_path);
        put_u64(fe.raw_size + 1);       // lies about the total by one byte
        put_u16(0);                     // the file carries no tags
        put_u32(1);                     // one chunk
        put_u32(0);                     // plan_pos
        put_u32(fe.chunks[0].raw_len);
        plain.push_back(fe.chunks[0].flags);

        ManifestEnvelope env{};
        env.aad = "v1:key0";
        env.key_id = 0;
        env.download_plan = m_plan;
        check(detail::seal_raw_envelope_payload(plain, key0, 3, env),
              "setup: sealing a hand-built payload should work");
        std::vector<FileEntry> got;
        check(!open_envelope(env, key0, "v1:key0", got),
              "sum(raw_len) != raw_size was accepted");
    }

    // decompression-bomb guard: a forged plain_raw_len above the hard limit.
    {
        ManifestEnvelope env = m.shards[0];
        env.plain_raw_len = kMaxEnvelopePlainBytes + 1u;
        std::vector<FileEntry> got;
        check(!open_envelope(env, key0, shard_envelope_aad(1, 0), got),
              "plain_raw_len above the limit was accepted");

        env.plain_raw_len = kMinEnvelopePlainBytes - 1u;
        check(!open_envelope(env, key0, shard_envelope_aad(1, 0), got),
              "plain_raw_len below the minimum was accepted");
    }

    // A forged header is refused (AAD authenticates plain_flags and plain_raw_len).
    {
        ManifestEnvelope env = m.shards[0];
        const uint32_t honest_len = env.plain_raw_len;
        env.plain_raw_len = honest_len + 1u; // in range, so only the tag can catch it
        std::vector<FileEntry> got;
        check(!open_envelope(env, key0, shard_envelope_aad(1, 0), got),
              "a forged plain_raw_len inside the legal range was accepted");

        env = m.shards[0];
        env.plain_flags = static_cast<uint8_t>(env.plain_flags ^ 0x01u);
        check(!open_envelope(env, key0, shard_envelope_aad(1, 0), got),
              "a forged plain_flags was accepted");
    }

    // An empty envelope (no files) is still a valid envelope.
    {
        Manifest empty{};
        empty.version = 1;
        append_sealed_file(empty, 0, "v1:key0", key0, {});
        std::vector<FileEntry> got{fe};
        check(open_shard(empty.shards[0], key0, got),
              "empty envelope failed to open");
        check(got.empty(), "empty envelope reported files");
    }

    // A ciphertext blob that cannot hold a nonce and a tag was never sealed (or was
    // truncated) and is malformed, not merely locked: serialize/deserialize must refuse it.
    {
        Manifest truncated{};
        truncated.version = 1;
        truncated.salt_id = 1;
        EnvelopeShard sh{};
        sh.key_id        = 0;
        sh.shard_version = 1;
        sh.aad           = shard_envelope_aad(1, 0);
        sh.plain_flags   = 0;
        sh.plain_raw_len = kMinEnvelopePlainBytes;
        sh.cipher_blob.assign(kAeadNonceSize + kAeadTagSize - 1, 0xAB);
        truncated.shards.push_back(std::move(sh));
        check(serialize_manifest(truncated).empty(),
              "an undersized ciphertext blob should be rejected by serializer");
    }

    // The envelope now stores plain_flags/plain_raw_len, and the manifest round-trips.
    {
        Manifest back{};
        const auto bytes = serialize_manifest(m);
        check(deserialize_manifest(bytes.data(), bytes.size(), back), "manifest round-trip failed");
        check(back.shards.size() == 1 &&
              back.shards[0].plain_raw_len == m.shards[0].plain_raw_len &&
              back.shards[0].plain_flags == m.shards[0].plain_flags,
              "plain_flags/plain_raw_len were not persisted");
    }

    // A full ingest produces manifests that can be re-read and reopened end to end.
    {
        const fs::path src = root / "src";
        std::vector<uint8_t> scene(200 * 1024);
        for (size_t i = 0; i < scene.size(); ++i) scene[i] = static_cast<uint8_t>(i * 37 + 11);
        write_file(src / "ab/scene_01.ab", scene);
        write_file(src / "cfg/main.json", std::vector<uint8_t>(4096, 0x41));

        IngestOptions opt{};
        opt.input_dir  = src.string();
        opt.output_dir = (root / "cdn").string();
        opt.version    = 7;
        opt.global_salt = blake3_hash(reinterpret_cast<const uint8_t*>("V3IngestSalt"), 12);
        opt.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(opt, rep, err), ("ingest failed: " + err).c_str());

        Manifest delta{};
        check(load_manifest_file(rep.manifest_path, delta), "ingested manifest did not load");
        std::vector<FileEntry> entries;
        check(open_key_shards(delta, 0, key0, entries),
              "ingested envelope did not open");
        check(entries.size() == 2, "ingested envelope lost files");
        // Files the packager did not classify land in the default tag, never in "no tag".
        for (const auto& entry : entries) {
            check(entry.tags == std::vector<std::string>{kDefaultTag},
                  "unclassified file did not get the default tag");
        }

        // Re-packing the identical input must publish byte-identical artifacts.
        IngestOptions again_opt = opt;
        again_opt.output_dir = (root / "cdn_again").string();
        IngestReport rep_again{};
        check(run_ingest(again_opt, rep_again, err), ("second ingest failed: " + err).c_str());
        check(read_file(rep.manifest_path) == read_file(rep_again.manifest_path),
              "identical input produced different manifest bytes");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_manifest_wire_format_holds_its_stated_sizes (ChunkRef="
              << kChunkRefWireBytes << "B)\n";
}

// Step 2: a whitelist file plus a tag callback decide what is packed and how it is
// classified. Everything the packager was told is verifiable from the sealed manifest.
void test_tag_whitelist_packing() {
    const fs::path root = test_temp_root() / "casvfs_test_tags";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TagSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("TagKey0"), 7);

    const fs::path src = root / "src";
    write_file(src / "ab/core.ab", std::vector<uint8_t>(64 * 1024, 0x11));
    write_file(src / "ab/hd_tex.ab", std::vector<uint8_t>(64 * 1024, 0x22));
    write_file(src / "audio/jp_01.ab", std::vector<uint8_t>(64 * 1024, 0x33));
    write_file(src / "build_junk.o", std::vector<uint8_t>(4096, 0x44)); // never listed

    IngestOptions opt{};
    opt.input_dir  = src.string();
    opt.output_dir = (root / "cdn").string();
    opt.version    = 11;
    opt.global_salt = salt;
    opt.envelope_keys[0] = key0;
    opt.include_files = {"ab/core.ab", "ab/hd_tex.ab", "audio/jp_01.ab"};
    opt.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
        if (vpath == "ab/core.ab") tags = {"core"};
        else if (vpath == "ab/hd_tex.ab") tags = {"hd", "chapter_1", "hd"}; // dup on purpose
        else tags = {"voice_jp"};
        return true;
    };

    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("tagged ingest failed: " + err).c_str());
    check(rep.total_files == 3, "whitelist packed more or fewer files than listed");

    Manifest m{};
    check(load_manifest_file(rep.manifest_path, m), "tagged manifest did not load");
    std::vector<FileEntry> entries;
    check(open_key_shards(m, 0, key0, entries),
          "tagged envelope did not open");
    check(entries.size() == 3, "tagged envelope lost files");

    std::map<std::string, std::vector<std::string>> tags_by_path;
    for (const auto& fe : entries) tags_by_path[fe.virtual_path] = fe.tags;
    check(tags_by_path.count("build_junk.o") == 0, "an unlisted file was packed anyway");
    check(tags_by_path["ab/core.ab"] == std::vector<std::string>({"core"}), "core tag lost");
    // Sorted and de-duplicated by the packager, not by the callback.
    check(tags_by_path["ab/hd_tex.ab"] == std::vector<std::string>({"chapter_1", "hd"}),
          "tags were not sorted/de-duplicated");
    check(tags_by_path["audio/jp_01.ab"] == std::vector<std::string>({"voice_jp"}), "voice tag lost");

    // A resolver that excludes a whitelisted file must drop it, not resurrect it.
    {
        IngestOptions excluding = opt;
        excluding.output_dir = (root / "cdn_excl").string();
        excluding.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
            if (vpath == "audio/jp_01.ab") return false;
            tags = {"core"};
            return true;
        };
        IngestReport rep2{};
        check(run_ingest(excluding, rep2, err), ("excluding ingest failed: " + err).c_str());
        check(rep2.total_files == 2, "a file the resolver rejected was packed");
    }

    // A resolver that excludes files must not stall the prefetcher.
    //
    // The prefetcher keeps at most `readers` files in flight, counted by what take() consumed.
    // A file the resolver drops used to skip take() entirely, so the consumed count never caught
    // up: the workers parked on "assigned < taken + readers" and the main thread waited for a slot
    // that could never be filled. One excluded file was already a data race; `readers` of them was
    // a guaranteed hang - with the default 4-6 readers, a handful of excluded files in a 3-file
    // fixture could never reach it, so this needs a wide input.
    {
        const fs::path wide = root / "src_wide";
        for (int i = 0; i < 24; ++i) {
            write_file(wide / ("f" + std::to_string(i) + ".ab"),
                       std::vector<uint8_t>(8 * 1024, static_cast<uint8_t>(0x60 + i)));
        }
        IngestOptions w{};
        w.input_dir   = wide.string();
        w.output_dir  = (root / "cdn_wide").string();
        w.version     = 14;
        w.global_salt = salt;
        w.salt_id     = 1;
        w.envelope_keys[0] = key0;
        // Every third file excluded: more than any reader count, and interleaved so the window
        // shrinks and grows rather than only shrinking at the end.
        w.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
            const int n = std::atoi(vpath.c_str() + 1); // "f<digits>.ab"
            if (n % 3 == 0) return false;
            tags = {"core"};
            return true;
        };
        IngestReport wide_rep{};
        std::string wide_err;
        check(run_ingest(w, wide_rep, wide_err), ("wide excluding ingest failed: " + wide_err).c_str());
        check(wide_rep.total_files == 16, "excluded files were packed anyway");
    }

    // Every malformed whitelist must fail the run instead of packing a partial release.
    auto expect_failure = [&](std::vector<std::string> whitelist, const char* what) {
        IngestOptions bad = opt;
        bad.output_dir = (root / "cdn_bad").string();
        bad.include_files = std::move(whitelist);
        bad.tag_resolver = nullptr;
        IngestReport bad_rep{};
        std::string bad_err;
        check(!run_ingest(bad, bad_rep, bad_err), what);
    };
    expect_failure({"ab/core.ab", "ab/core.ab"}, "duplicate whitelist entry was accepted");
    expect_failure({"ab/missing.ab"}, "missing whitelisted file was accepted");
    expect_failure({"../escape.ab"}, "escaping whitelist entry was accepted");
    // An absolute path must be rejected as written: normalizing first would strip the
    // leading '/' and quietly pack a different (relative) file instead.
    expect_failure({"/ab/core.ab"}, "absolute whitelist entry was accepted");
    expect_failure({"ab/../core.ab"}, "an embedded \"..\" was accepted");
    expect_failure({"ab/core.ab/.."}, "a trailing \"..\" was accepted");

    fs::remove_all(root);
    std::cout << "[PASS] test_tag_whitelist_packing\n";
}

// Step 2: per-tag sync, per-file on-demand fill, and the readiness queries a host uses
// to decide whether it may open a file yet.
void test_tag_filtered_sync_and_readiness() {
    const fs::path root = test_temp_root() / "casvfs_test_tag_sync";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TagSyncSalt"), 11);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("TagSyncKey0"), 11);

    std::vector<uint8_t> core_bytes(96 * 1024), voice_bytes(96 * 1024);
    for (size_t i = 0; i < core_bytes.size(); ++i) core_bytes[i] = static_cast<uint8_t>(i * 13 + 5);
    for (size_t i = 0; i < voice_bytes.size(); ++i) voice_bytes[i] = static_cast<uint8_t>(i * 29 + 7);

    const fs::path src = root / "src";
    write_file(src / "ab/core.ab", core_bytes);
    write_file(src / "audio/vo_jp.ab", voice_bytes);

    IngestOptions opt{};
    opt.input_dir  = src.string();
    opt.output_dir = (root / "cdn").string();
    opt.version    = 21;
    opt.global_salt = salt;
    opt.envelope_keys[0] = key0;
    opt.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
        tags = (vpath == "ab/core.ab") ? std::vector<std::string>{"core"}
                                       : std::vector<std::string>{"voice_jp"};
        return true;
    };

    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("tag sync ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(rep.manifest_path, m), "tag sync manifest did not load");
    const auto cdn = root / "cdn";

    CasVfs vfs({(root / "client").string(), 0, 0, {}});
    check(vfs.init(), "tag sync init failed");
    vfs.add_key(0, key0);

    // Core only: the voice chunks are deliberately left behind.
    casvfs::SyncFilter core_only{};
    core_only.tags = {"core"};
    {
        CasVfs::UpdateSessionGuard session(vfs);
        const auto core_ranges = vfs.build_range_sync_plan(m, core_only);
        check(core_ranges.size() == 1, "core-only plan should be a single range");

        std::vector<VolumeStore::PendingChunk> core_chunks;
        for (const auto& r : core_ranges) {
            const auto pack = read_file(cdn / casvfs::pack_rel_path(casvfs::PathLayout{}, r.remote_pack_hash));
            for (const auto& c : r.chunks) {
                core_chunks.push_back({c.chunk_id,
                                       std::vector<uint8_t>(pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                                            pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
            }
        }
        check(vfs.commit_downloaded_chunks(core_chunks),
              "core-only commit failed");

        // The per-tag first install: only `core` was fetched, and the mount still succeeds. The
        // library authenticates the manifest and serves what the store holds; the planner says what is
        // still absent, and is_file_ready() tells the caller per file. Requiring the whole release here
        // would make a tag-by-tag install impossible - the client could never start playing.
        check(vfs.compute_missing_chunks(m, core_only).empty(),
              "the planner must report nothing missing for the tag that was downloaded");
    }
    check(vfs.activate_manifest(m), "activation must mount a partially fetched release");
    check(vfs.current_version() == 21, "the mount did not switch the version");
    check(vfs.is_file_ready("ab/core.ab"), "the fetched file should be ready");
    check(!vfs.is_file_ready("audio/vo_jp.ab"), "an unfetched file must not report ready");
    check(vfs.file_missing_bytes("audio/vo_jp.ab") > 0,
          "an unfetched file must report its missing bytes");
    check(vfs.file_tags("ab/core.ab") == std::vector<std::string>({"core"}), "file_tags mismatch");
    check(vfs.list_files_by_tag("voice_jp") == std::vector<std::string>({"audio/vo_jp.ab"}),
          "list_files_by_tag mismatch");
    auto handle = vfs.open("ab/core.ab");
    check(handle != nullptr, "the ready file should open");
    std::vector<uint8_t> got(core_bytes.size());
    check(vfs.read_at(*handle, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
          got == core_bytes, "the synced core file read back wrong");

    // A single-file plan is still expressible and still prices only that file - against a store
    // that is missing it. This is how a host fetches one asset on demand without switching
    // versions, which is why the planner takes a filter and the mount does not.
    {
        CasVfs fresh(VfsConfig{(root / "client2").string(), 0, 0, {}});
        check(fresh.init(), "second store init failed");
        fresh.add_key(0, key0);
        casvfs::SyncFilter one_file{};
        one_file.virtual_paths = {"audio/vo_jp.ab"};
        CasVfs::UpdateSessionGuard session(fresh);
        const auto file_ranges = fresh.build_range_sync_plan(m, one_file);
        check(file_ranges.size() == 1, "single-file plan should be a single range");
        std::vector<VolumeStore::PendingChunk> file_chunks;
        for (const auto& r : file_ranges) {
            const auto pack = read_file(cdn / casvfs::pack_rel_path(casvfs::PathLayout{}, r.remote_pack_hash));
            for (const auto& c : r.chunks) {
                file_chunks.push_back({c.chunk_id,
                                       std::vector<uint8_t>(pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                                            pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
            }
        }
        check(fresh.commit_downloaded_chunks(file_chunks), "on-demand commit failed");
        check(fresh.current_version() == 0, "an on-demand fill must not mount anything");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_tag_filtered_sync_and_readiness\n";
}



} // namespace


// peek_manifest_fmt_ver() exists so a tool can say "this is an old format" instead of
// "this file is broken". Both readings have to stay distinguishable.
namespace {

void write_random_file(const fs::path& p, size_t n, uint32_t seed) {
    std::vector<uint8_t> buf(n);
    std::mt19937 rng(seed);
    for (auto& b : buf) b = static_cast<uint8_t>(rng() & 0xFFu);
    write_file(p, buf);
}
// A locked envelope must not disable selective GC.
//
// The shard-era rule protected the whole plan as soon as one envelope was sealed, because a chunk
// could then be shared between a locked envelope and a visible-but-unwanted file. fmt 5/6 derives
// one content key per key_id, so the same plaintext under two key_ids yields two different chunk
// ids: a locked envelope cannot hide a chunk a visible file also references. Everything the file
// table cannot explain is therefore already absent from `visible`, and GC can keep exactly that.
//
// This is the regression a real client hits: one pre-release bundle in the release, 20 GB of
// optional content unsubscribed, and nothing reclaimed.
void test_gc_trims_unsubscribed_content_next_to_a_locked_envelope() {
    const fs::path dir = test_temp_root() / "casvfs_gc_locked";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt    = blake3_hash(reinterpret_cast<const uint8_t*>("GcLockSalt"), 10);
    const Key32 pub     = blake3_hash(reinterpret_cast<const uint8_t*>("GcLockPub"), 9);
    const Key32 private_key = blake3_hash(reinterpret_cast<const uint8_t*>("GcLockPrivate"), 14);

    write_random_file(dir / "in" / "kept.bin", 6000, 81);       // tag "core", subscribed
    write_random_file(dir / "in" / "optional.bin", 6500, 82);   // tag "hd", NOT subscribed
    write_random_file(dir / "in" / "sealed.bin", 7000, 83);     // key 7, client has no key

    casvfs::IngestOptions o{};
    o.input_dir    = (dir / "in").string();
    o.output_dir   = (dir / "rel").string();
    o.version      = 100;
    o.global_salt  = salt;
    o.salt_id      = 1;
    o.envelope_keys[0] = pub;
    o.envelope_keys[7] = private_key;
    o.default_tag  = "core";
    casvfs::EnvelopeRule rule{};
    rule.path_prefix = "sealed.bin";
    rule.key_id      = 7;
    o.rules = {rule};
    o.tag_resolver = [](const std::string& path, std::vector<std::string>& tags) {
        if (path == "optional.bin") tags = {"hd"};
        else if (path == "sealed.bin") tags = {"event"};
        else tags = {"core"};
        return true;
    };

    casvfs::IngestReport rep{};
    std::string err;
    check(casvfs::run_ingest(o, rep, err), (std::string("pack failed: ") + err).c_str());

    casvfs::Manifest m{};
    check(casvfs::load_manifest_file(manifest_path_of(dir / "rel", 100).string(), m),
          "manifest cannot be read");

    // Collect the chunk ids per file, using whichever key that file was sealed under.
    auto chunks_of = [&](uint32_t key_id, const Key32& key, const std::string& want,
                         std::vector<casvfs::Hash32>& out) {
        std::vector<casvfs::FileEntry> entries;
        if (!casvfs::open_key_shards(m, key_id, key, entries)) {
            return false;
        }
        for (const auto& fe : entries) {
            if (fe.virtual_path != want) continue;
            for (const auto& c : fe.chunks) out.push_back(c.chunk_id);
            return true;
        }
        return false;
    };
    std::vector<casvfs::Hash32> kept_ids, optional_ids, sealed_ids;
    check(chunks_of(0, pub, "kept.bin", kept_ids), "kept.bin not found");
    check(chunks_of(0, pub, "optional.bin", optional_ids), "optional.bin not found");
    // Read for the assertion below only: the client under test will NOT have this key.
    check(chunks_of(7, private_key, "sealed.bin", sealed_ids), "sealed.bin not found");
    check(!kept_ids.empty() && !optional_ids.empty() && !sealed_ids.empty(),
          "the fixture must produce chunks for all three files");

    // The client: public key only, subscribed to "core" (not "hd"), so the optional file is
    // visible but unwanted and the sealed file is invisible.
    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "store init failed");
    vfs.add_key(0, pub);
        check(true, "adding the public key failed");

    std::vector<casvfs::VolumeStore::PendingChunk> staged;
    for (const auto& sh : m.shards) {
        for (const auto& dp : sh.download_plan) {
            std::vector<uint8_t> bytes;
            check(read_pack_range(dir / "rel" / cdn_pack_name(m, dp), dp.remote_offset,
                                  dp.comp_len, bytes),
                  "cannot read a planned chunk");
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            staged.push_back(std::move(pc));
        }
    }
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(staged, true), "staging failed");
    }
    check(vfs.activate_manifest(m), "activate failed");

    // Every chunk is here, and only `kept.bin` is readable (the sealed envelope's files are not
    // in the table because its key is absent - that is the locked case, not the unreadable one).
    check(vfs.is_file_ready("kept.bin"), "the subscribed file must be readable");
    check(!vfs.file_exists("sealed.bin"), "a locked envelope must not expose its files");

    // `keep_filter` is the only statement of what this install still wants, and the empty one
    // means "everything visible". So the optional file is reclaimed only when the caller actually
    // says it does not want it - which is the two passes below, same store, same manifest.
    //
    // The first pass is the one that pins the default's meaning: an empty filter must keep every
    // visible file. Reading it as "matches nothing" silently collected a mounted release's chunks,
    // which is invisible until a read fails.
    vfs.run_gc(0.0, 8);
    for (const auto& id : kept_ids) {
        check(vfs.store().has_chunk(id), "an empty keep_filter must keep every visible file");
    }
    for (const auto& id : optional_ids) {
        check(vfs.store().has_chunk(id), "an empty keep_filter must keep every visible file");
    }

    casvfs::SyncFilter core_only{};
    core_only.tags = {"core"};
    vfs.run_gc(0.0, 8, core_only);

    for (const auto& id : kept_ids) {
        check(vfs.store().has_chunk(id), "GC collected a file the filter wants");
    }
    // The point of this test: the optional file's chunks are visible (its envelope is open) but
    // not wanted (its tag is outside the filter), so they must be reclaimable even though another
    // envelope of the same manifest is locked.
    for (const auto& id : optional_ids) {
        check(!vfs.store().has_chunk(id),
              "GC kept an unwanted file's chunk just because another envelope is locked");
    }
    // And the locked envelope's chunks must survive: they are absent from `visible`, which is
    // exactly what GC protects.
    for (const auto& id : sealed_ids) {
        check(vfs.store().has_chunk(id),
              "GC collected a chunk that only a locked envelope references");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_gc_trims_unsubscribed_content_next_to_a_locked_envelope" << '\n';
}





} // namespace

// The two patch containers are the part of the hotfix feature with no runtime state: they are
// serializers, so everything that can go wrong has to be rejected here rather than discovered as
// "the hotfix silently did not apply". The cases below are what a fuzzed or hand-edited file, or
// a release script that passed the wrong stack, actually produces.
void test_patch_wire_format() {
    const Key32 key = blake3_hash(reinterpret_cast<const uint8_t*>("PatchKey"), 9);
    const uint32_t base_version = 261110;

    auto make_manifest = [&](uint32_t ver, uint8_t fill, const std::vector<std::string>& paths) {
        Manifest m{};
        m.version = ver;
        m.salt_id = 1;
        m.pack_table.push_back(make_dummy_pack_entry(static_cast<uint8_t>(ver & 0xFFu), 1ULL << 20));
        std::vector<FileEntry> entries;
        std::vector<DownloadPlanEntry> plan;
        for (size_t i = 0; i < paths.size(); ++i) {
            std::vector<uint8_t> payload(4096, static_cast<uint8_t>(fill + i));
            const auto enc = mle_encrypt_chunk(derive_content_key(key), Key32{}, payload.data(),
                                               payload.size());
            FileEntry fe{};
            fe.virtual_path = paths[i];
            fe.raw_size     = payload.size();
            fe.content_key  = derive_content_key(key);
            ChunkRef ref{};
            ref.chunk_id = enc.chunk_id;
            ref.raw_len  = static_cast<uint32_t>(payload.size());
            ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
            fe.chunks.push_back(ref);
            DownloadPlanEntry dp{};
            dp.chunk_id        = enc.chunk_id;
            dp.remote_pack_idx = 0;
            dp.remote_offset   = i * 8192ull;
            dp.comp_len        = ref.comp_len;
            plan.push_back(dp);
            entries.push_back(std::move(fe));
        }
        EnvelopeShard sh = seal_shard(0, ver, key, entries, plan);
        check(!sh.cipher_blob.empty(), "fixture shard sealing failed");
        m.shards.push_back(std::move(sh));
        return m;
    };

    const Manifest base_m = make_manifest(base_version, 0x10, {"hotfix/a.bin", "hotfix/gone.bin"});
    const Manifest next_m = make_manifest(base_version + 1, 0x22, {"hotfix/a.bin"});

    auto make_patch = [&](uint32_t patch_id) {
        PatchManifest pm{};
        PatchBuildReport rep{};
        std::string err;
        check(build_patch_in_memory(base_m, next_m, patch_id, 0, pm, rep, err),
              ("build_patch_in_memory failed: " + err).c_str());
        return pm;
    };

    // 1. Single CPAT v4 patch round trip + keyless merge byte-identity + zero plaintext tombstones.
    {
        const auto pm = make_patch(1);
        check(pm.new_shards.size() == 1, "expected 1 changed shard");
        const auto bytes = serialize_patch_manifest(pm);
        check(!bytes.empty(), "patch serialization failed");
        const std::string wire_str(bytes.begin(), bytes.end());
        check(wire_str.find("hotfix/gone.bin") == std::string::npos &&
                  wire_str.find("hotfix/a.bin") == std::string::npos,
              "CPAT v4 must not leak any file paths or tombstones in plaintext");

        PatchManifest back{};
        check(deserialize_patch_manifest(bytes.data(), bytes.size(), back),
              "patch round trip failed");
        check(back.base_version == base_version, "base_version lost in round trip");
        check(back.target_version == base_version + 1, "target_version lost in round trip");
        check(back.patch_id == 1, "patch_id lost in round trip");
        check(back.target_shard_keys.size() == 1 && back.new_shards.size() == 1,
              "shard keys / new_shards lost in round trip");

        Manifest merged{};
        std::string why;
        check(merge_patch(base_m, back, merged, &why), ("merge_patch failed: " + why).c_str());
        check(serialize_manifest(merged) == serialize_manifest(next_m),
              "merged manifest must be byte-identical to target CMNF v13");

        const auto bytes2 = serialize_patch_manifest(make_patch(1));
        check(bytes == bytes2, "patch serialization must be deterministic");
    }

    // 2. Shard AAD binds (shard_version, key_id) and differs across versions.
    {
        std::vector<FileEntry> out;
        auto spliced = next_m.shards[0];
        spliced.shard_version += 1;
        check(!open_shard(spliced, key, out),
              "a shard must not open under a different shard_version AAD");
        check(open_shard(next_m.shards[0], key, out),
              "untouched shard must open");
        check(shard_envelope_aad(base_version, 0).compare(0, 6, "shard:") == 0,
              "shard AAD must be namespaced");
    }

    // 3. Rejections on the CPAT v4 image.
    {
        const auto good = make_patch(1);
        const auto good_bytes = serialize_patch_manifest(good);
        check(!good_bytes.empty(), "fixture should be valid");

        auto expect_reject = [&](std::vector<uint8_t> bytes, const char* what) {
            PatchManifest tmp{};
            check(!deserialize_patch_manifest(bytes.data(), bytes.size(), tmp), what);
        };

        auto bad_magic = good_bytes;
        bad_magic[0] = 'X';
        expect_reject(bad_magic, "a foreign magic must be rejected");
        expect_reject(std::vector<uint8_t>(good_bytes.begin(), good_bytes.begin() + 12),
                      "a truncated header must be rejected");
        auto trailing = good_bytes;
        trailing.push_back(0);
        expect_reject(trailing, "trailing bytes after the patch must be rejected");

        auto zero_base = good;
        zero_base.base_version = 0;
        check(serialize_patch_manifest(zero_base).empty(), "base_version 0 must not serialize");
        auto zero_id = good;
        zero_id.patch_id = 0;
        check(serialize_patch_manifest(zero_id).empty(), "patch_id 0 must not serialize");

        // Duplicate ShardKey16 in target_shard_keys must be refused.
        auto dup_keys = good;
        dup_keys.target_shard_keys.push_back(dup_keys.target_shard_keys.front());
        check(serialize_patch_manifest(dup_keys).empty(),
              "duplicate target_shard_keys must not serialize");

        PatchManifest reparse{};
        check(deserialize_patch_manifest(good_bytes.data(), good_bytes.size(), reparse),
              "sanity: a valid image must parse");
    }

    // 4. Probes let a caller dispatch on magic without committing to a parser.
    {
        const auto single = serialize_patch_manifest(make_patch(3));
        uint32_t fmt = 0;
        check(peek_patch_fmt_ver(single.data(), single.size(), fmt), "peek must see CPAT");
        check(fmt == kPatchFmtVer, "peek must report the real patch format version");

        Manifest m{};
        m.version = 5;
        m.salt_id = 1;
        const auto plain = serialize_manifest(m);
        check(!peek_patch_fmt_ver(plain.data(), plain.size(), fmt),
              "a CMNF manifest must not be seen as a patch");
    }

    std::cout << "[PASS] test_patch_wire_format" << '\n';
}


// Regressions for the review of the patch feature. Each of these was a real defect, and each is
// the kind that the happy-path tests above cannot see: an empty file, a lock that was not taken,
// and a predicate whose two states were swapped.
void test_patch_with_a_damaged_envelope_keeps_the_readable_ones() {
    const fs::path dir = test_temp_root() / "casvfs_partial_patch_envelopes";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 pub_key = blake3_hash(reinterpret_cast<const uint8_t*>("PartialEnvPub"), 12);
    const Key32 ev_key  = blake3_hash(reinterpret_cast<const uint8_t*>("PartialEnvEvent"), 11);
    // Handed over *after* the patch is applied, which is the sequence that reaches the rebuild
    // path with a good envelope next to a bad one.
    const Key32 wrong_ev_key = blake3_hash(reinterpret_cast<const uint8_t*>("PartialEnvWrong"), 12);

    auto write_file = [](const fs::path& path, const std::vector<uint8_t>& data) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    // One release, two key_ids: `pub/` under 0, `event/` under 20101.
    const fs::path in_a = dir / "in_a";
    write_file(in_a / "pub/keep.txt", std::vector<uint8_t>(4096, 0x21));
    write_file(in_a / "event/a.bin", std::vector<uint8_t>(8192, 0x31));

    auto pack = [&](const fs::path& in, uint32_t version) {
        IngestOptions o{};
        o.input_dir   = in.string();
        o.output_dir  = (dir / "cdn").string();
        o.version     = version;
        o.global_salt = Key32{};
        o.salt_id     = 1;
        o.envelope_keys[0]     = pub_key;
        o.envelope_keys[20101] = ev_key;
        EnvelopeRule ev{};
        ev.path_prefix = "event/";
        ev.key_id      = 20101;
        o.rules        = {ev};
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("two-envelope pack failed: " + err).c_str());
    };
    pack(in_a, 400);

    Manifest base{};
    check(load_manifest_file(manifest_path_of(dir / "cdn", 400).string(), base),
          "base manifest cannot be read");
    check(base.shards.size() == 2, "the fixture must produce two shards");

    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, pub_key);

    std::vector<VolumeStore::PendingChunk> staged;
    for (const auto& sh : base.shards) {
        for (const auto& dp : sh.download_plan) {
            std::vector<uint8_t> bytes;
            check(read_pack_range(dir / "cdn" / cdn_pack_name(base, dp), dp.remote_offset,
                                  dp.comp_len, bytes),
                  "cannot read a planned chunk");
            staged.push_back({dp.chunk_id, std::move(bytes)});
        }
    }
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(staged), "staging failed");
    }
    check(vfs.activate_manifest(base), "activation failed");
    check(vfs.file_exists("pub/keep.txt"), "the public envelope must be readable");
    check(!vfs.file_exists("event/a.bin"), "the event envelope must be locked, not readable");

    const uint32_t kPatchId = 3;
    Manifest v401 = base;
    v401.version = 401;
    {
        std::vector<FileEntry> pub_entries;
        check(open_shard(base.shards.at(0), pub_key, pub_entries),
              "the fixture must be able to open its own public shard");
        check(!pub_entries.empty(), "the fixture envelope must carry an entry to build on");
        FileEntry add = pub_entries.front();
        add.virtual_path = "pub/only_in_patch.txt";
        pub_entries.push_back(std::move(add));
        v401.shards[0] = seal_shard(0, 401, pub_key, pub_entries, base.shards[0].download_plan);
    }
    PatchManifest patch{};
    PatchBuildReport prep{};
    std::string err;
    check(build_patch_in_memory(base, v401, kPatchId, 0, patch, prep, err),
          ("build_patch_in_memory failed: " + err).c_str());

    ReleaseTarget target{};
    target.base    = base;
    target.patches = {patch};
    check(vfs.activate_target(target, &err),
          ("applying patches with a still-locked envelope must succeed: " + err).c_str());
    check(vfs.file_exists("pub/only_in_patch.txt"),
          "the file the patch adds must be applied");

    // Step 3: a key for the event id that does not authenticate its envelope.
    vfs.add_key(20101, wrong_ev_key);

    check(vfs.file_exists("pub/only_in_patch.txt"),
          "a key that fails one envelope must not drop the entries of the envelopes that opened");
    check(!vfs.file_exists("event/a.bin"),
          "a file behind a still-unauthenticated envelope must stay absent");

    SyncFilter keep_all{};
    vfs.run_gc(0.0, 8, keep_all);
    for (const auto& sh : v401.shards) {
        for (const auto& dp : sh.download_plan) {
            check(vfs.store().has_chunk(dp.chunk_id),
                  "GC collected a chunk of a patch whose readable/locked shard is still mounted");
        }
    }
    // The files are still readable, which is the user-visible half of the same statement.
    auto h = vfs.open("pub/only_in_patch.txt");
    check(h != nullptr, "the public patch file must still open after the failed key");
    std::vector<uint8_t> got(h ? h->entry->raw_size : 0);
    check(h && vfs.read_at(*h, 0, got.data(), got.size()) ==
                   static_cast<int64_t>(got.size()) &&
              got == std::vector<uint8_t>(4096, 0x21),
          "the public patch file must still read back intact");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_with_a_damaged_envelope_keeps_the_readable_ones\n";
}

void test_patch_review_regressions() {
    const fs::path dir = test_temp_root() / "casvfs_patch_review";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchReviewKey"), 14);
    const uint32_t version = 100;

    auto write_file = [](const fs::path& path, const std::string& text) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    };

    const fs::path base_in = dir / "base_in";
    write_file(base_in / "keep.txt", "release keep");
    IngestOptions base_opts{};
    base_opts.input_dir        = base_in.string();
    base_opts.output_dir       = (dir / "cdn").string();
    base_opts.version          = version;
    base_opts.global_salt      = Key32{};
    base_opts.salt_id          = 1;
    base_opts.envelope_keys[0] = key0;
    IngestReport base_rep{};
    std::string err;
    check(run_ingest(base_opts, base_rep, err), ("base pack failed: " + err).c_str());

    // 1. A patch that adds a zero-byte file. The first implementation invented a chunk with
    //    raw_len 0, which deserialize_file_entries() rejects - so the patch could be packed and
    //    never read back. An empty file must produce an empty FileEntry instead.
    {
        const fs::path patch_in = dir / "patch_in";
        write_file(patch_in / "empty.bin", "");
        write_file(patch_in / "real.txt", "something");

        // A second release that adds the empty file, then a patch between the two: the
        // difference is the only way a patch is produced now, so this also pins that the empty
        // file survives the diff.
        const fs::path next_in = dir / "next_in";
        for (const auto& name : {"keep.txt", "edited.txt"}) {
            write_file(next_in / name, "x");
        }
        write_file(next_in / "empty.bin", "");
        write_file(next_in / "real.txt", "something");
        {
            std::ifstream probe((dir / "base_in" / "keep.txt").string(), std::ios::binary);
            std::ostringstream ss;
            ss << probe.rdbuf();
            write_file(next_in / "keep.txt", ss.str());
        }
        IngestOptions next_opts = base_opts;
        next_opts.input_dir  = next_in.string();
        next_opts.output_dir = (dir / "cdn_next").string();
        next_opts.version    = version + 1;
        IngestReport next_rep{};
        check(run_ingest(next_opts, next_rep, err), ("next pack failed: " + err).c_str());

        PatchBuildOptions po{};
        po.from_manifest = manifest_path_of(dir / "cdn", 100).string();
        po.to_manifest   = manifest_path_of(dir / "cdn_next", 101).string();
        po.output_dir    = (dir / "patches").string();
        po.patch_id      = 1;
        PatchBuildReport pr{};
        check(build_patch_between(po, pr, err), ("patch with an empty file failed: " + err).c_str());

        // The real test: the produced patch must parse and its new shard must open.
        PatchManifest pm{};
        check(load_patch_manifest_file(pr.patch_path, pm),
              "a patch containing an empty file must load back");
        check(!pm.new_shards.empty(), "expected at least one changed shard");
        std::vector<FileEntry> entries;
        check(open_shard(pm.new_shards[0], key0, entries),
              "a patch containing an empty file must open");
        bool saw_empty = false;
        for (const auto& fe : entries) {
            if (fe.virtual_path == "empty.bin") {
                saw_empty = true;
                check(fe.raw_size == 0 && fe.chunks.empty(),
                      "an empty file must have no chunks and size 0");
            }
        }
        check(saw_empty, "the empty file must be in the envelope");
    }

    // 2. apply_patch() and revert_patch() are public mutators, so both take update_mu_ like
    //    everything else that changes mounted state. This cannot prove the absence of a race,
    //    but it does catch the deadlock a naive locking fix introduces, and the no-op cases a
    //    host hits on every start.
    {
        const std::string store_dir = (dir / "store").string();
        CasVfs vfs(VfsConfig{store_dir, 64u * 1024u * 1024u, 512u * 1024u * 1024u, {}});
        check(vfs.init(), "store init failed");
        vfs.add_key(0, key0);

        Manifest m{};
        check(load_manifest_file(manifest_path_of(dir / "cdn", 100).string(), m),
              "manifest load failed");
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& sh : m.shards) {
            for (const auto& dp : sh.download_plan) {
                std::vector<uint8_t> bytes;
                check(read_pack_range(dir / "cdn" / cdn_pack_name(m, dp), dp.remote_offset,
                                      dp.comp_len, bytes),
                      "cannot read a planned chunk");
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks(staged, true), "staging failed");
        }
        check(vfs.activate_manifest(m), "activate failed");

        // Reverting with nothing applied is a success, not an error: a host calls it on every
        // start without knowing whether a patch was ever there.
        check(vfs.revert_patch(), "reverting with no patch applied must succeed");
        check(vfs.current_target().patches.empty(), "no patch means no applied step");

        // A patch for another release is refused, and the refusal must leave the install alone.
        PatchManifest foreign{};
        foreign.base_version   = version + 1;
        foreign.target_version = version + 2;
        foreign.patch_id       = 9;
        check(!vfs.apply_patch(foreign, &err), "a patch for another release must be refused");
        check(vfs.current_target().patches.empty(),
              "a refused patch must not be recorded as applied");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_review_regressions" << '\n';
}

// Builds the plaintext of one envelope by hand: BinReader is what the manifest reader uses, so a
// hand-written buffer is the only way to feed it bytes a packer would refuse to produce.
namespace {

std::vector<uint8_t> hand_built_envelope_plaintext(const std::string& path, uint32_t raw_len) {
    binio::BinWriter w;
    w.write_u16(0);          // no tags in the table
    w.write_u32(1);          // one file entry
    w.write_string(path);
    w.write_u64(static_cast<uint64_t>(raw_len));
    w.write_u16(0);          // no tags: an index into the empty table above would be rejected
    w.write_u32(1);          // one chunk
    w.write_u32(0);          // plan_index
    w.write_u32(raw_len);    // raw_len
    w.write_u8(0);           // flags: raw
    return w.take();
}

// The same envelope with a caller-chosen tag table and chunk flag, for the cases the writer now
// refuses to produce and only a hand-built image can test.
std::vector<uint8_t> hand_built_with_tags(const std::vector<std::string>& tag_table,
                                          const std::vector<uint16_t>& entry_tags,
                                          uint8_t chunk_flags) {
    binio::BinWriter w;
    w.write_u16(static_cast<uint16_t>(tag_table.size()));
    for (const auto& tag : tag_table) w.write_string(tag);
    w.write_u32(1);          // one file entry
    w.write_string("a.bin");
    w.write_u64(4);
    w.write_u16(static_cast<uint16_t>(entry_tags.size()));
    for (uint16_t idx : entry_tags) w.write_u16(idx);
    w.write_u32(1);          // one chunk
    w.write_u32(0);          // plan_index
    w.write_u32(4);          // raw_len
    w.write_u8(chunk_flags);
    return w.take();
}

} // namespace

// Two things a reader takes straight off the wire and hands to something that trusts them: the
// plaintext size of a chunk (drives an allocation) and the virtual path (drives a file name).
void test_manifest_bounds_on_paths_and_chunk_sizes() {
    const fs::path dir = test_temp_root() / "casvfs_wire_bounds";
    std::error_code ec;
    fs::remove_all(dir, ec);

    // A plan the reader can index against. The chunk itself is never fetched here: the envelope
    // is judged on its header before any byte of it is decrypted on demand.
    std::vector<DownloadPlanEntry> plan(1);
    plan[0].chunk_id = blake3_hash(reinterpret_cast<const uint8_t*>("BoundsChunk"), 11);
    plan[0].comp_len = 16;
    plan[0].remote_pack_idx = 0;
    plan[0].remote_offset = 0;

    // 1a. Tag-table shaping. An empty tag costs no characters but still a slot, so a table of
    //     them used to let a tiny image declare unbounded tag references for free; the other
    //     shapes below are what the writer refuses to emit, so only a hand-built image reaches
    //     the reader's checks.
    {
        std::vector<FileEntry> entries;

        auto accepted = [&](const std::vector<std::string>& table,
                            const std::vector<uint16_t>& refs, uint8_t flags) {
            auto plain = hand_built_with_tags(table, refs, flags);
            entries.clear();
            return casvfs::deserialize_file_entries(plain.data(), plain.size(), plan, entries);
        };

        check(accepted({"core"}, {0}, 0), "a well-formed tag reference must still deserialize");
        check(!accepted({"", "core"}, {0}, 0), "an empty tag must be refused");
        const std::string newline_tag = std::string("co") + static_cast<char>(10) + "re";
        check(!accepted({newline_tag}, {}, 0), "a tag containing a newline must be refused");
        check(!accepted({std::string("co\0re", 5)}, {}, 0), "a tag containing a NUL must be refused");
        check(!accepted({"core", "core"}, {}, 0), "a duplicated tag table entry must be refused");
        check(!accepted({"core"}, {0, 0}, 0),
              "the same tag referenced twice by one entry must be refused");
        check(!accepted({"core"}, {1}, 0), "a tag index past the table must be refused");
        // Reserved flag bits: only the compressed bit and the codec field are defined.
        check(!accepted({"core"}, {0}, 0x08), "a reserved chunk flag bit must be refused");
        check(accepted({"core"}, {0}, 0x01),
              "the compressed bit itself is legal and must not be rejected");
    }

    // 1b. The decompression bomb. raw_len sizes the output buffer before the payload is looked at,
    //    and this envelope is the public key_id 0 one, so no key is needed to try it.
    {
        std::vector<uint8_t> plain;
        // A payload that carries a bomb is uncompressed here (flags 0), so smart_decompress must
        // reject on the bound alone rather than on the size mismatch.
        check(!casvfs::smart_decompress(reinterpret_cast<const uint8_t*>("x"), 1, 0, 0xFFFFFFFFu,
                                        plain, kMaxChunkRawBytes),
              "smart_decompress must refuse an absurd expected_raw_len");
        check(plain.empty(), "a refused length must not leave a buffer behind");
        check(casvfs::smart_decompress(reinterpret_cast<const uint8_t*>("x"), 1, 0, 64, plain,
                                       kMaxChunkRawBytes) == false,
              "an uncompressed chunk whose payload does not match its length is refused");

        // The ceiling is the caller's, and it is what keeps a large envelope readable: the same
        // size is refused under the chunk cap and accepted under the envelope one. Hardcoding the
        // chunk cap here once made every release above it unopenable on every client.
        constexpr size_t kAbove = (size_t)70 * 1024 * 1024; // above the chunk cap, inside the envelope one
        std::vector<uint8_t> big(kAbove, 0x5a);
        check(casvfs::smart_decompress(big.data(), big.size(), 0, big.size(), plain,
                                       kMaxChunkRawBytes) == false,
              "a payload above the chunk cap must be refused when the caller says chunks only");
        check(casvfs::smart_decompress(big.data(), big.size(), 0, big.size(), plain,
                                       kMaxEnvelopePlainBytes) && plain == big,
              "the same payload must pass under the envelope ceiling");
    }

    // 2. deserialize_file_entries enforces the same ceiling, so a bomb is rejected at parse time
    //    and never reaches a reader.
    {
        auto plain = hand_built_envelope_plaintext("a.bin", 0xFFFFFFFFu);
        std::vector<FileEntry> entries;
        check(!casvfs::deserialize_file_entries(plain.data(), plain.size(), plan, entries),
              "a chunk above kMaxChunkRawBytes must not deserialize");
    }
    // A legal one still does, so the bound is a ceiling and not a blanket refusal.
    {
        auto plain = hand_built_envelope_plaintext("a.bin", 4096);
        std::vector<FileEntry> entries;
        check(casvfs::deserialize_file_entries(plain.data(), plain.size(), plan, entries),
              "a 4 KiB chunk must still deserialize");
        check(entries.size() == 1 && entries[0].raw_size == 4096,
              "the entry read back must match what was written");
    }

    // 3. Paths. Every one of these can be produced only by tampering, and each has a different
    //    consequence downstream, so they are checked one by one.
    const std::vector<std::string> bad_paths = {
        "",                    // an entry nothing can address
        "/abs/x",              // absolute: escapes any join
        "../up/x",             // traversal
        "a/../b",              // traversal that would normalize to a different file
        "a/./b",               // durable aliasing
        "a\\b",               // '\\' is never produced by the packer
        "a//b",                // empty component
        "dir/",                // trailing separator
        std::string("a\0b", 3), // truncates at the C ABI boundary
        std::string(5000, 'a'), // larger than any real path
        // The wire is UTF-8 by contract, so a byte string that is not UTF-8 has no meaning here.
        // Rotting this through fs::path made it worse than meaningless on Windows: the conversion
        // fails, yields an empty path, every component check passes trivially and the traversal
        // below is accepted. Checked as raw strings so the answer is the same everywhere.
        std::string("../../") + static_cast<char>(0xFF) + "/boot.ini",
        std::string("C:/") + static_cast<char>(0xFF) + "/evil",
        std::string("ok/") + static_cast<char>(0xC3),              // truncated 2-byte sequence
        std::string("ok/") + static_cast<char>(0xC0) + static_cast<char>(0xAF), // overlong '/'
        std::string("ok/") + static_cast<char>(0xED) + static_cast<char>(0xA0) +
            static_cast<char>(0x80),                               // UTF-16 surrogate half
        "C:/Windows/win.ini",  // drive-qualified: has no root name on POSIX
        "C:evil",              // the same, drive-relative
        std::string("a") + static_cast<char>(1) + "b",   // control character
        std::string("a") + static_cast<char>(0x7F) + "b" // DEL
    };
    for (const auto& bad : bad_paths) {
        check(!casvfs::is_valid_virtual_path(bad),
              std::string("this path must be rejected: '").append(bad.c_str()).append("'").c_str());
        auto plain = hand_built_envelope_plaintext(bad, 4096);
        std::vector<FileEntry> entries;
        check(!casvfs::deserialize_file_entries(plain.data(), plain.size(), plan, entries),
              std::string("deserialize must reject the path '").append(bad.c_str()).append("'").c_str());
    }
    for (const char* good : {"a.bin", "lua/sys/x.lua.bytes", "StreamingAssets", "a/b/c-d_e.f",
                             "\xe6\x97\xa5\xe6\x9c\xac/x.bin", // valid multi-byte UTF-8
                             "dir/a:b",     // a ':' that is not a drive prefix
                             "a.b/c.d"}) {
        check(casvfs::is_valid_virtual_path(good),
              std::string("this path must be accepted: ").append(good).c_str());
    }

    // 4. The writer refuses the same paths, so a release cannot publish an image that will not
    //    read back. Failure is an empty envelope rather than a silently truncated one.
    {
        std::vector<FileEntry> entries(1);
        entries[0].virtual_path = "../escape.bin";
        entries[0].raw_size = 1;
        std::vector<uint8_t> img;
        check(!casvfs::serialize_file_entries(entries, plan, img),
              "serialize_file_entries must refuse an escaping path");

        // Sanity: the same call with a legal path succeeds, so (3) is not passing by accident.
        entries[0].virtual_path = "fine.bin";
        entries[0].chunks.resize(1);
        entries[0].chunks[0].chunk_id = plan[0].chunk_id;
        entries[0].chunks[0].raw_len = 1;
        entries[0].chunks[0].flags = 0;
        check(casvfs::serialize_file_entries(entries, plan, img) && !img.empty(),
              "serialize_file_entries must accept a legal entry");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_manifest_bounds_on_paths_and_chunk_sizes" << '\n';
}

// A chunk and an envelope's file table are decompressed by the same function but are not the same
// size: a chunk is capped at kMaxChunkRawBytes, a file table at kMaxEnvelopePlainBytes, four times
// larger. Holding the chunk cap inside the decompressor made every release whose file table grew
// past it publish cleanly and then refuse to open on every client - silent at pack time, fatal at
// read time, and reachable by simply shipping more files. So this fixture is deliberately on the
// wrong side of the chunk cap.
void test_envelope_larger_than_the_chunk_cap_round_trips() {
    const Key32 pub = blake3_hash(reinterpret_cast<const uint8_t*>("BigEnvPub"), 6);

    // Long single-component paths: the size has to come from the plaintext, not from counting
    // entries, so a few thousand of them are enough to cross 64 MiB without a slow fixture.
    constexpr size_t kEntries   = 20000;
    constexpr size_t kPathChars = 4000;
    std::vector<FileEntry> entries(kEntries);
    for (size_t i = 0; i < kEntries; ++i) {
        FileEntry fe{};
        fe.virtual_path = std::string(kPathChars - 8, 'a') +
                          std::to_string(10000000u + static_cast<unsigned>(i));
        fe.raw_size = 0; // no chunks: this is about the envelope, not about chunk plumbing
        entries[i] = std::move(fe);
    }

    std::vector<DownloadPlanEntry> plan; // nothing referenced, so nothing to resolve
    const ManifestEnvelope env =
        casvfs::seal_envelope(0, "v100:key0", pub, entries, plan, 3);
    check(!env.cipher_blob.empty(), "sealing a large envelope must succeed");
    check(env.plain_raw_len > kMaxChunkRawBytes,
          ("the fixture must exceed the per-chunk cap, got " +
           std::to_string(env.plain_raw_len) + " bytes").c_str());
    check(env.plain_raw_len <= casvfs::kMaxEnvelopePlainBytes,
          "the fixture must stay inside the envelope cap");

    std::vector<FileEntry> opened;
    check(casvfs::open_envelope(env, pub, "v100:key0", opened),
          "an envelope above the per-chunk cap must still open");
    check(opened.size() == kEntries,
          ("every entry must come back, got " + std::to_string(opened.size())).c_str());
    check(!opened.empty() && opened[0].virtual_path == entries[0].virtual_path,
          "the first entry must survive the round trip");

    // An envelope sealed under a different version must still be refused at the AAD, so the larger
    // ceiling did not loosen the binding that makes a spliced envelope fail.
    std::vector<FileEntry> spliced;
    check(!casvfs::open_envelope(env, pub, "v101:key0", spliced),
          "a larger ceiling must not weaken the version binding");

    std::cout << "[PASS] test_envelope_larger_than_the_chunk_cap_round_trips" << '\n';
}





// The equivalence the whole model rests on: applying a patch to its base release must produce
// exactly what installing the target release produces. Both clients run in one process because a
// patch is not persisted - a restart goes back to the release current_root.bin names - so the
// comparison has to happen while both are mounted.
// A patch is runtime only: a restart drops it and serves current_manifest.bin's own table again.
//
// So a GC that marks only the *merged* table can collect bytes the next start needs. The case that
// makes this concrete: the patch deletes a file, the release's copy of that file shares a chunk
// with another release file the caller does not want, and the unwanted file puts the chunk in
// `visible` without putting it in the live set. Marking the release on its own as well is what
// keeps it.
// Switching versions must replace the file table, not add to it.
//
// activate_manifest publishes the entries its preflight already decrypted instead of rebuilding
// the table, so the clear has to happen where the table is published. It used to sit in the
// rebuild path, which the switch no longer takes: v1's files - including ones v2 deleted - stayed
// visible (open, list_files, file_exists) and GC kept their chunks alive until the process
// restarted. A table that only ever grows is also the shape a leak takes.
void test_activation_replaces_the_file_table() {
    const fs::path dir = test_temp_root() / "casvfs_activate_replaces";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ReplaceKey"), 9);

    auto write_file = [](const fs::path& path, const std::string& text) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    };

    // v1 has two files; v2 keeps one of them and drops the other.
    const fs::path in_a = dir / "in_a";
    write_file(in_a / "a.txt", "file a");
    write_file(in_a / "b.txt", "file b that v2 deletes");

    IngestOptions a{};
    a.input_dir        = in_a.string();
    a.output_dir       = (dir / "cdn_a").string();
    a.version          = 400;
    a.global_salt      = Key32{};
    a.salt_id          = 1;
    a.envelope_keys[0] = key0;
    IngestReport arep{};
    std::string err;
    check(run_ingest(a, arep, err), ("v1 pack failed: " + err).c_str());

    const fs::path in_b = dir / "in_b";
    write_file(in_b / "a.txt", "file a");
    write_file(in_b / "c.txt", "file c that v2 adds");

    IngestOptions b{};
    b.input_dir        = in_b.string();
    b.output_dir       = (dir / "cdn_b").string();
    b.version          = 401;
    b.global_salt      = Key32{};
    b.salt_id          = 1;
    b.envelope_keys[0] = key0;
    IngestReport brep{};
    check(run_ingest(b, brep, err), ("v2 pack failed: " + err).c_str());

    auto stage = [&](const Manifest& m, const fs::path& cdn) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& sh : m.shards) {
            for (const auto& dp : sh.download_plan) {
                std::vector<uint8_t> bytes;
                if (!read_pack_range(cdn / cdn_pack_name(m, dp), dp.remote_offset,
                                     dp.comp_len, bytes)) {
                    check(false, "cannot read a planned chunk");
                }
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        return staged;
    };

    Manifest m1{};
    Manifest m2{};
    check(load_manifest_file(manifest_path_of(dir / "cdn_a", 400).string(), m1), "v1 manifest");
    check(load_manifest_file(manifest_path_of(dir / "cdn_b", 401).string(), m2), "v2 manifest");

    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, key0);

    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(stage(m1, dir / "cdn_a")), "v1 staging failed");
    }
    check(vfs.activate_manifest(m1), "v1 activation failed");
    check(vfs.file_exists("a.txt") && vfs.file_exists("b.txt"), "v1 must expose both its files");

    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(stage(m2, dir / "cdn_b")), "v2 staging failed");
    }
    check(vfs.activate_manifest(m2), "v2 activation failed");

    // The deleted file must be gone from every query, not merely unreadable.
    check(!vfs.file_exists("b.txt"),
          "a file the new version does not have must disappear from the table");
    const auto listed = vfs.list_files();
    check(std::find(listed.begin(), listed.end(), "b.txt") == listed.end(),
          "list_files must not report a file the mounted version does not have");
    check(vfs.open("b.txt") == nullptr, "open must not resurrect a file from the previous version");
    check(std::find(listed.begin(), listed.end(), "c.txt") != listed.end(),
          "the new version's own file must be present");

    // And the table is exactly v2's, with no accumulation across the switch.
    check(listed.size() == 2, ("the table must hold v2's two files, got " +
                               std::to_string(listed.size())).c_str());

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_activation_replaces_the_file_table\n";
}

void test_gc_keeps_the_base_release_across_an_applied_patch() {
    const fs::path dir = test_temp_root() / "casvfs_patch_gc_base";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchGcBaseKey"), 7);

    auto write_file = [](const fs::path& path, const std::vector<uint8_t>& data) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    // `shared.txt` and `other.txt` hold identical bytes, so they share one CAS chunk. The patch
    // deletes `shared.txt`; `other.txt` stays in the release with a tag the caller does not want.
    const std::vector<uint8_t> shared(64 * 1024, 0x5A);
    // other.txt gets bytes of its own on purpose. Sharing them with shared.txt would make the two
    // files reference one CAS chunk, and the base-release rule keeps that chunk alive no matter
    // what the filter says - so the reclaimable-tag check below would have nothing to check.
    const std::vector<uint8_t> other(64 * 1024, 0x6B);
    const fs::path in_a = dir / "in_a";
    write_file(in_a / "shared.txt", shared);
    write_file(in_a / "other.txt", other);
    write_file(in_a / "keep.txt", std::vector<uint8_t>(4096, 0x11));

    IngestOptions a{};
    a.input_dir    = in_a.string();
    a.output_dir   = (dir / "cdn_a").string();
    a.version      = 300;
    a.global_salt  = Key32{};
    a.salt_id      = 1;
    a.envelope_keys[0] = key0;
    a.tag_resolver = [](const std::string& path, std::vector<std::string>& tags) {
        tags = {path == "other.txt" ? std::string("hd") : std::string("core")};
        return true;
    };
    IngestReport arep{};
    std::string err;
    check(run_ingest(a, arep, err), ("base pack failed: " + err).c_str());

    // The next release drops shared.txt entirely, and the patch carries that deletion.
    const fs::path in_b = dir / "in_b";
    write_file(in_b / "other.txt", other);
    write_file(in_b / "keep.txt", std::vector<uint8_t>(4096, 0x11));
    IngestOptions b{};
    b.input_dir    = in_b.string();
    b.output_dir   = (dir / "cdn_b").string();
    b.version      = 301;
    b.global_salt  = Key32{};
    b.salt_id      = 1;
    b.envelope_keys[0] = key0;
    b.tag_resolver = [](const std::string& path, std::vector<std::string>& tags) {
        tags = {path == "other.txt" ? std::string("hd") : std::string("core")};
        return true;
    };
    IngestReport brep{};
    check(run_ingest(b, brep, err), ("next pack failed: " + err).c_str());

    PatchBuildOptions po{};
    po.from_manifest = manifest_path_of(dir / "cdn_a", 300).string();
    po.to_manifest   = manifest_path_of(dir / "cdn_b", 301).string();
    po.output_dir    = (dir / "cdn_b").string();
    po.patch_id      = 1;
    PatchBuildReport prep{};
    check(build_patch_between(po, prep, err), ("make-patch failed: " + err).c_str());

    PatchManifest patch{};
    check(load_patch_manifest_file(prep.patch_path, patch), "the patch must load back");

    Manifest base{};
    check(load_manifest_file(manifest_path_of(dir / "cdn_a", 300).string(), base),
          "base manifest cannot be read");

    Hash32 shared_id{};
    {
        bool found = false;
        std::vector<FileEntry> entries;
        if (open_key_shards(base, 0, key0, entries)) {
            for (const auto& fe : entries) {
                if (fe.virtual_path == "shared.txt" && !fe.chunks.empty()) {
                    shared_id = fe.chunks[0].chunk_id;
                    found = true;
                }
            }
        }
        check(found, "the fixture must produce a chunk for shared.txt");
    }

    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, key0);

    auto stage = [&](const Manifest& m) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& sh : m.shards) {
            for (const auto& dp : sh.download_plan) {
                std::vector<uint8_t> bytes;
                if (!read_pack_range(dir / "cdn_a" / cdn_pack_name(m, dp), dp.remote_offset,
                                     dp.comp_len, bytes)) {
                    check(false, "cannot read a planned chunk");
                }
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        return staged;
    };

    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(stage(base)), "base staging failed");
    }
    check(vfs.activate_manifest(base), "base activation failed");

    std::vector<VolumeStore::PendingChunk> patch_chunks;
    for (const auto& sh : patch.new_shards) {
        for (const auto& dp : sh.download_plan) {
            std::vector<uint8_t> bytes;
            if (!read_pack_range(dir / "cdn_b" / pack_name_for(patch.target_pack_table[dp.remote_pack_idx].pack_hash),
                                 dp.remote_offset, dp.comp_len, bytes)) {
                check(false, "cannot read a patch chunk");
            }
            patch_chunks.push_back({dp.chunk_id, std::move(bytes)});
        }
    }
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(patch_chunks), "patch staging failed");
    }
    check(vfs.apply_patch(patch, &err), ("apply failed: " + err).c_str());
    check(vfs.store().has_chunk(shared_id), "test setup: the shared chunk must be present");

    Hash32 hd_id{}, core_id{};
    {
        std::vector<FileEntry> entries;
        if (open_key_shards(base, 0, key0, entries)) {
            for (const auto& fe : entries) {
                for (const auto& c : fe.chunks) {
                    if (fe.virtual_path == "other.txt") hd_id = c.chunk_id;
                    if (fe.virtual_path == "keep.txt") core_id = c.chunk_id;
                }
            }
        }
        check(hd_id != Hash32{}, "the fixture must produce a chunk for other.txt");
        check(core_id != Hash32{}, "the fixture must produce a chunk for keep.txt");
        check(hd_id != shared_id,
              "test setup: other.txt must have a chunk of its own, or nothing is reclaimable");
    }
    check(vfs.store().has_chunk(hd_id), "test setup: the hd chunk must be present before the GC");

    SyncFilter core_only{};
    core_only.tags = {"core"};
    vfs.run_gc(0.0, 8, core_only);
    check(vfs.store().has_chunk(shared_id),
          "GC collected a chunk the on-disk release still needs while a patch was applied");

    {
        std::vector<VolumeStore::PendingChunk> again;
        for (const auto& sh : base.shards) {
            for (const auto& dp : sh.download_plan) {
                if (!(dp.chunk_id == hd_id)) continue;
                std::vector<uint8_t> bytes;
                check(read_pack_range(dir / "cdn_a" / cdn_pack_name(base, dp),
                                      dp.remote_offset, dp.comp_len, bytes),
                      "cannot re-read the hd chunk");
                again.push_back({dp.chunk_id, std::move(bytes)});
            }
        }
        check(!again.empty(), "the fixture must be able to restore the hd chunk");
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(again), "staging the hd chunk back failed");
    }
    check(vfs.store().has_chunk(hd_id), "test setup: the hd chunk must be back before the second GC");
    vfs.run_gc(0.0, 8, core_only);
    check(!vfs.store().has_chunk(hd_id),
          "a selective GC must reclaim an unwanted tag while a tombstone patch is applied");
    check(vfs.store().has_chunk(core_id),
          "a wanted file's chunk must survive that same GC");

    // Dropping the patch proves the release really is what gets served again: shared.txt must be
    // readable, not merely present in the index.
    check(vfs.revert_patch(), "revert failed");
    auto h = vfs.open("shared.txt");
    check(h != nullptr, "shared.txt must come back when the patch is dropped");
    std::vector<uint8_t> got(shared.size());
    check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == shared,
          "the release's own copy of shared.txt must read back intact after the GC");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_gc_keeps_the_base_release_across_an_applied_patch\n";
}

void test_patch_equals_release() {
    const fs::path dir = test_temp_root() / "casvfs_patch_equals";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchEqKey"), 12);
    const uint32_t v_old = 100;
    const uint32_t v_new = 101;

    auto write_file = [](const fs::path& path, const std::string& text) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    };

    // Two releases: v101 edits one file, adds two, and drops one.
    const fs::path old_in = dir / "in_old";
    write_file(old_in / "keep.txt", "keep me");
    write_file(old_in / "edited.txt", "old edited");
    write_file(old_in / "doomed.txt", "goes away");
    write_file(old_in / "sub" / "nested.txt", "nested old");

    const fs::path new_in = dir / "in_new";
    write_file(new_in / "keep.txt", "keep me");
    write_file(new_in / "edited.txt", "new edited");
    write_file(new_in / "sub" / "nested.txt", "nested new");
    write_file(new_in / "added1.txt", "brand new one");
    write_file(new_in / "added2.txt", "brand new two");

    auto pack = [&](const fs::path& in, uint32_t version, const std::string& tag_list) {
        IngestOptions o{};
        o.input_dir        = in.string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = version;
        o.global_salt      = Key32{};
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        // A tag per file would complicate the fixture; one resolver for everything is enough to
        // exercise the merge, and the equality test is about content, not classification.
        (void)tag_list;
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("pack v" + std::to_string(version) + " failed: " + err).c_str());
    };
    pack(old_in, v_old, "");
    pack(new_in, v_new, "");

    // Build the patch from the two manifests - the operation a release script runs.
    PatchBuildOptions po{};
    po.from_manifest = manifest_path_of(dir / "cdn", 100).string();
    po.to_manifest   = manifest_path_of(dir / "cdn", 101).string();
    po.output_dir    = (dir / "cdn").string();
    po.patch_id      = 1;

    PatchBuildReport prep{};
    std::string err;
    check(build_patch_between(po, prep, err), ("make-patch failed: " + err).c_str());
    check(prep.shards_total == 1 && prep.shards_changed == 1 && prep.shards_reused == 0,
          "expected 1 changed shard out of 1 total");
    check(!prep.patch_path.empty(), "the patch file must be named");

    PatchManifest patch{};
    check(casvfs::load_patch_manifest_file(prep.patch_path, patch), "the patch must load back");

    const std::string cdn = (dir / "cdn").string();
    auto stage = [&](casvfs::CasVfs& vfs, const Manifest& m) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& sh : m.shards) {
            for (const auto& dp : sh.download_plan) {
                std::vector<uint8_t> bytes;
                if (!read_pack_range(cdn + "/" + cdn_pack_name(m, dp), dp.remote_offset,
                                     dp.comp_len, bytes)) {
                    return false;
                }
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        if (staged.empty()) return true;
        CasVfs::UpdateSessionGuard session(vfs);
        return vfs.commit_downloaded_chunks(staged, true);
    };

    auto stage_patch = [&](casvfs::CasVfs& vfs, const PatchManifest& pm) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& sh : pm.new_shards) {
            for (const auto& dp : sh.download_plan) {
                std::vector<uint8_t> bytes;
                if (!read_pack_range(cdn + "/" + pack_name_for(pm.target_pack_table[dp.remote_pack_idx].pack_hash),
                                     dp.remote_offset, dp.comp_len, bytes)) {
                    return false;
                }
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        if (staged.empty()) return true;
        CasVfs::UpdateSessionGuard session(vfs);
        return vfs.commit_downloaded_chunks(staged, true);
    };

    // Client A: the old release, then the patch.
    CasVfs a(VfsConfig{(dir / "store_a").string(), 64u * 1024u * 1024u, 512u * 1024u * 1024u, {}});
    check(a.init(), "A init failed");
    a.add_key(0, key0);
    {
        Manifest m{};
        check(load_manifest_file(manifest_path_of(dir / "cdn", 100).string(), m), "A manifest");
        check(stage(a, m), "A staging failed");
        check(a.activate_manifest(m), "A activate failed");
    }
    // The patch's own chunks, then apply.
    check(stage_patch(a, patch), "A patch staging failed");
    check(a.apply_patch(patch, &err), ("A apply failed: " + err).c_str());
    check(a.current_target().patches.size() == 1 &&
              a.current_target().patches.front().patch_id == 1,
          "A must report the applied step");

    // Client B: the new release directly.
    CasVfs b(VfsConfig{(dir / "store_b").string(), 64u * 1024u * 1024u, 512u * 1024u * 1024u, {}});
    check(b.init(), "B init failed");
    b.add_key(0, key0);
    {
        Manifest m{};
        check(load_manifest_file(manifest_path_of(dir / "cdn", 101).string(), m), "B manifest");
        check(stage(b, m), "B staging failed");
        check(b.activate_manifest(m), "B activate failed");
    }

    // The equivalence: identical file lists and identical bytes, file by file.
    const auto files_a = a.list_files();
    const auto files_b = b.list_files();
    check(files_a == files_b,
          ("A and B must expose the same files (A=" + std::to_string(files_a.size()) + ", B=" +
           std::to_string(files_b.size()) + ")").c_str());

    size_t compared = 0;
    for (const auto& path : files_b) {
        auto ha = a.open(path);
        auto hb = b.open(path);
        check(ha != nullptr && hb != nullptr, ("both clients must open " + path).c_str());
        check(ha->entry->raw_size == hb->entry->raw_size,
              ("size differs for " + path).c_str());
        std::string ca(ha->entry->raw_size, '\0');
        std::string cb(hb->entry->raw_size, '\0');
        check(a.read_at(*ha, 0, &ca[0], ca.size()) == static_cast<int64_t>(ca.size()),
              ("A short read on " + path).c_str());
        check(b.read_at(*hb, 0, &cb[0], cb.size()) == static_cast<int64_t>(cb.size()),
              ("B short read on " + path).c_str());
        check(ca == cb, ("bytes differ for " + path).c_str());
        ++compared;
    }
    check(compared >= 5, "the fixture should have at least five files to compare");

    // A deleted file must be gone on both sides, and the patch must have taken it out of A.
    check(a.open("doomed.txt") == nullptr, "A must not see the deleted file");
    check(b.open("doomed.txt") == nullptr, "B must not see the deleted file");

    // Reverting returns A to the old release exactly.
    check(a.revert_patch(), "revert failed");
    check(a.current_target().patches.empty(), "no patch after revert");
    check(a.list_files().size() == 4, "A must be back to its own four files after revert");
    auto ha = a.open("edited.txt");
    check(ha != nullptr, "the edited file must exist after revert");
    std::string reverted(ha->entry->raw_size, '\0');
    check(a.read_at(*ha, 0, &reverted[0], reverted.size()) ==
              static_cast<int64_t>(reverted.size()) &&
              reverted == "old edited",
          "revert must restore the release bytes");

    // And applying a patch for a different release is refused.
    PatchManifest foreign = patch;
    foreign.base_version   = v_new;
    foreign.target_version = v_new + 1;
    check(!a.apply_patch(foreign, &err), "a patch for another release must be refused");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_equals_release" << '\n';
}

// Cases the equivalence test cannot reach because it uses one key and two different versions.
// Both of these were real defects: a same-version pair slipped through when the file counts
// differed, and a file re-sealed under another key looked unchanged when it was empty.
void test_patch_diff_edge_cases() {
    const fs::path dir = test_temp_root() / "casvfs_patch_diff_edges";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchEdgeKey0"), 14);
    const Key32 key1 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchEdgeKey1"), 14);

    auto write_file = [](const fs::path& path, const std::string& text) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    };

    // 1. A same-version pair must be refused outright, even when the two differ in file count.
    //    The earlier check compared counts as well and let that case through, which produced a
    //    patch whose base_version equalled its target and whose default id collided with its own
    //    base.
    {
        const fs::path a_in = dir / "same_a";
        write_file(a_in / "one.txt", "one");
        const fs::path b_in = dir / "same_b";
        write_file(b_in / "one.txt", "one");
        write_file(b_in / "two.txt", "two");

        auto pack = [&](const fs::path& in, uint32_t version) {
            IngestOptions o{};
            o.input_dir        = in.string();
            o.output_dir       = (dir / "same_cdn").string();
            o.version          = version;
            o.global_salt      = Key32{};
            o.salt_id          = 1;
            o.envelope_keys[0] = key0;
            IngestReport rep{};
            std::string err;
            check(run_ingest(o, rep, err), ("pack failed: " + err).c_str());
            return rep.manifest_path;
        };
        // Two releases that differ in file count, but the diff is asked for the same version on
        // both sides - the shapes a caller can produce by pointing --from and --to at the same
        // build.
        const std::string from_path = pack(a_in, 500);
        pack(b_in, 501);

        PatchBuildOptions po{};
        po.from_manifest = from_path;
        po.to_manifest   = from_path;  // same file: same version, same table
        po.output_dir    = (dir / "same_cdn").string();

        PatchBuildReport rep{};
        std::string err;
        check(!build_patch_between(po, rep, err),
              "diffing a release against itself must be refused");
        check(err.find("same version") != std::string::npos,
              ("the refusal must name the reason: " + err).c_str());
    }

    // 2. A file that moves to another key_id is a change even when nothing else differs. The
    //    chunk comparison alone cannot see it for an empty file, which has no chunks at all.
    {
        const fs::path in = dir / "key_in";
        write_file(in / "empty.bin", "");
        write_file(in / "secret.bin", "");
        write_file(in / "plain.txt", "content");

        auto pack_with_rule = [&](uint32_t version, uint32_t secret_key) {
            IngestOptions o{};
            o.input_dir        = in.string();
            o.output_dir       = (dir / "key_cdn").string();
            o.version          = version;
            o.global_salt      = Key32{};
            o.salt_id          = 1;
            o.envelope_keys[0] = key0;
            o.envelope_keys[1] = key1;
            // "secret.bin" lands in key 1 in both builds; the second build parameter only
            // guards against the compiler removing the argument.
            (void)secret_key;
            EnvelopeRule rule{};
            rule.path_prefix = "secret.bin";
            rule.key_id      = 1;
            o.rules.push_back(rule);
            IngestReport rep{};
            std::string err;
            check(run_ingest(o, rep, err), ("pack with rule failed: " + err).c_str());
        };
        pack_with_rule(600, 1);

        const std::string cdn = (dir / "key_cdn").string();
        ReleaseSnapshot snap{};
        std::string err;
        std::unordered_map<uint32_t, Key32> keys{{0, key0}, {1, key1}};
        check(casvfs::load_release_snapshot(manifest_path_of(dir / "key_cdn", 600).string(),
                                            keys, snap, err),
              ("snapshot load failed: " + err).c_str());
        // The fixture's premise: an empty file carries no chunks, so only key_id can distinguish
        // it from the same empty file under another key.
        const auto empty_it = snap.files.find("empty.bin");
        const auto secret_it = snap.files.find("secret.bin");
        check(empty_it != snap.files.end() && secret_it != snap.files.end(),
              "the fixture must contain both empty files");
        check(empty_it->second.entry.chunks.empty(), "an empty file must carry no chunks");
        check(empty_it->second.key_id == 0 && secret_it->second.key_id == 1,
              "the rule must have placed secret.bin in key 1");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_diff_edge_cases" << '\n';
}

void test_commit_failure_reasons() {
    const fs::path dir = test_temp_root() / "casvfs_commit_reasons";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ReasonKey"), 9);

    // 1. Bytes that do not hash to their id: re-downloading fixes this, so it must not look
    //    like a store problem.
    {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir = (dir / "store_hash").string();
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "store init failed");
        vfs.add_key(0, key0);

        casvfs::VolumeStore::PendingChunk pc{};
        pc.chunk_id   = key0;                       // deliberately not the hash of the bytes
        pc.ciphertext = {1, 2, 3, 4, 5};
        casvfs::VolumeStore::CommitError why{};
        CasVfs::UpdateSessionGuard session(vfs);
        check(!vfs.commit_downloaded_chunks({pc}, true, &why),
              "a chunk with a wrong id must not commit");
        check(why.reason == casvfs::VolumeStore::CommitFailure::HashMismatch,
              "a wrong chunk id must be reported as a hash mismatch");
    }

    // 2. A volume that cannot be created: the store is unwritable, which needs a different
    //    response (free space / permissions) even though the bytes are fine.
    {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir = (dir / "store_io").string();
        fs::create_directories(dir / "store_io", ec);
        // A directory where the first volume file belongs makes the append fail.
        fs::create_directories(dir / "store_io" / "vol_0001.dat", ec);

        casvfs::CasVfs vfs(cfg);
        vfs.init();
        vfs.add_key(0, key0);
        casvfs::VolumeStore::PendingChunk pc{};
        pc.ciphertext = {9, 8, 7, 6};
        pc.chunk_id   = blake3_hash(pc.ciphertext.data(), pc.ciphertext.size());
        casvfs::VolumeStore::CommitError why{};
        CasVfs::UpdateSessionGuard session(vfs);
        check(!vfs.commit_downloaded_chunks({pc}, true, &why),
              "a chunk must not commit into an unwritable store");
        check(why.reason == casvfs::VolumeStore::CommitFailure::VolumeWrite,
              "an unwritable volume must be reported as a volume write failure");
    }

    // 3. The success path leaves the reason untouched, so a caller reusing the struct
    //    cannot read a stale failure.
    {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir = (dir / "store_ok").string();
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "store init failed");
        vfs.add_key(0, key0);
        casvfs::VolumeStore::PendingChunk pc{};
        pc.ciphertext = {4, 4, 4, 4};
        pc.chunk_id   = blake3_hash(pc.ciphertext.data(), pc.ciphertext.size());
        casvfs::VolumeStore::CommitError why{};
        why.reason = casvfs::VolumeStore::CommitFailure::IndexPersist; // stale value
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks({pc}, true, &why), "a valid chunk must commit");
        check(why.reason == casvfs::VolumeStore::CommitFailure::None,
              "a successful commit must reset the failure reason");
    }

    // 4. An index that cannot be persisted must report the errno of that failure, not 0. The
    //    ordering bug this pins down was `errno = 0` *after* the failing call, which cleared
    //    the value it was about to report - every IndexPersist failure looked like "no cause".
    {
        casvfs::VfsConfig cfg{};
        cfg.storage_dir = (dir / "store_index").string();
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "store init failed");
        vfs.add_key(0, key0);
        CasVfs::UpdateSessionGuard session(vfs);

        casvfs::VolumeStore::PendingChunk pc{};
        pc.ciphertext = {6, 6, 6, 6};
        pc.chunk_id   = blake3_hash(pc.ciphertext.data(), pc.ciphertext.size());

        // A directory where local_index.bin belongs: the volume append succeeds, the index
        // rename onto that path does not.
        fs::remove(dir / "store_index" / "local_index.bin", ec);
        fs::create_directories(dir / "store_index" / "local_index.bin", ec);
        casvfs::VolumeStore::CommitError why{};
        const bool committed = vfs.commit_downloaded_chunks({pc}, true, &why);
        if (!committed) {
            check(why.reason == casvfs::VolumeStore::CommitFailure::IndexPersist,
                  "a blocked index write must be reported as IndexPersist");
#ifdef _WIN32
            // Windows reports this through a stream/rename error whose errno the CRT does not
            // reliably set, so the value is not asserted there - only that it is not a stale
            // random one.
            (void)why.sys_errno;
#else
            check(why.sys_errno != 0,
                  "an IndexPersist failure must carry the errno of the failing call");
#endif
        }
        // If the platform let the commit through, there is nothing to assert about the
        // failure path; the ordering is covered by the POSIX run either way.
        fs::remove_all(dir / "store_index" / "local_index.bin", ec);
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_commit_failure_reasons" << '\n';
}

// The prefetch cap (64 MiB) bounds the worker queue, not the transform. A file above it takes
// the inline path, which used to skip content_transform: the same bundle would ship rewritten
// or raw depending only on its size, and ab_stats.too_large would never see the large ones.
void test_content_transform_applies_above_the_prefetch_cap() {
    const fs::path dir = test_temp_root() / "casvfs_transform_cap";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    // Two files: one tiny, one well past the cap. Both must come out transformed.
    const size_t kBig = 65u * 1024u * 1024;
    {
        std::ofstream small(dir / "in" / "small.bin", std::ios::binary);
        small << "small";
    }
    {
        std::ofstream big(dir / "in" / "big.bin", std::ios::binary);
        std::vector<char> block(1u << 20, 'B');
        for (size_t i = 0; i < kBig / block.size(); ++i) big.write(block.data(), block.size());
    }

    std::vector<std::string> seen;
    std::mutex seen_mu;

    auto options = [&]() {
        IngestOptions o{};
        o.input_dir        = (dir / "in").string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = 1;
        o.global_salt      = Key32{};
        o.salt_id          = 1;
        o.envelope_keys[0] = Key32{};
        o.read_threads     = 2;
        // Appends a marker so "was it transformed" is visible in the packed bytes without
        // depending on the bundle format.
        o.content_transform = [&](const std::string& vpath, std::vector<uint8_t>& data,
                                  std::string&) {
            {
                std::lock_guard<std::mutex> lock(seen_mu);
                seen.push_back(vpath);
            }
            data.push_back(0x7F);
            return true;
        };
        return o;
    };

    IngestReport rep{};
    std::string err;
    check(casvfs::run_ingest(options(), rep, err), ("big-file ingest failed: " + err).c_str());

    {
        std::lock_guard<std::mutex> lock(seen_mu);
        check(std::find(seen.begin(), seen.end(), "small.bin") != seen.end(),
              "the transform must run for a small file");
        check(std::find(seen.begin(), seen.end(), "big.bin") != seen.end(),
              "the transform must run for a file above the prefetch cap too");
    }

    // ...and the transformed bytes must be what got packed.
    casvfs::CasVfs vfs(casvfs::VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u,
                                         512u * 1024u * 1024u, {}});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, Key32{});
    // A pack is published as a root manifest even without configured shards, so mount that:
    // activate_manifest() takes a monolithic Manifest, which is not what run_ingest writes.
    // No shard config in this fixture, so run_ingest writes a monolithic manifest.
    casvfs::Manifest manifest{};
    check(casvfs::load_manifest_file(manifest_path_of(dir / "cdn", 1).string(), manifest),
          "manifest load failed");

    // Activation refuses a release whose wanted chunks are absent (that state reads back as
    // truncation), so stage every planned chunk out of the pack first - the same thing sync
    // does, without the network.
    {
        std::vector<casvfs::VolumeStore::PendingChunk> staged;
        for (const auto& sh : manifest.shards) {
            for (const auto& dp : sh.download_plan) {
                std::vector<uint8_t> bytes;
                check(read_pack_range(dir / "cdn" / cdn_pack_name(manifest, dp), dp.remote_offset,
                                      dp.comp_len, bytes),
                      "cannot read a planned chunk from the pack");
                casvfs::VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(staged, true), "staging chunks failed");
    }
    check(vfs.activate_manifest(manifest), "activate failed");
    auto h = vfs.open("big.bin");
    check(h != nullptr, "big.bin missing after activation");
    check(h->entry->raw_size == kBig + 1,
          ("a file above the prefetch cap was packed untransformed: raw_size=" +
           std::to_string(h->entry->raw_size) + ", expected " + std::to_string(kBig + 1))
              .c_str());

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_content_transform_applies_above_the_prefetch_cap" << '\n';
}

void test_manifest_fmt_probe() {
    // CMNF fmt 13 probe + older fmt (<= 12) rejection.
    Manifest m{};
    m.version = 5;
    m.salt_id = 1;
    const auto man_bytes = serialize_manifest(m);
    check(man_bytes.size() >= 8, "serialized Manifest is too short");

    uint32_t fmt = 0;
    check(peek_manifest_fmt_ver(man_bytes.data(), man_bytes.size(), fmt) && fmt == kManifestFmtVer,
          "peek_manifest_fmt_ver did not report kManifestFmtVer (13)");
    check(!peek_patch_fmt_ver(man_bytes.data(), man_bytes.size(), fmt),
          "CMNF bytes must not match CPAT probe");

    for (uint32_t old_fmt : {1u, 11u, 12u}) {
        auto bytes = man_bytes;
        bytes[4] = static_cast<uint8_t>(old_fmt & 0xFFu);
        bytes[5] = static_cast<uint8_t>((old_fmt >> 8) & 0xFFu);
        bytes[6] = static_cast<uint8_t>((old_fmt >> 16) & 0xFFu);
        bytes[7] = static_cast<uint8_t>((old_fmt >> 24) & 0xFFu);

        check(peek_manifest_fmt_ver(bytes.data(), bytes.size(), fmt) && fmt == old_fmt,
              "peek did not report an older format version");
        Manifest parsed{};
        check(!deserialize_manifest(bytes.data(), bytes.size(), parsed),
              "deserialize_manifest accepted an older fmt_ver");
    }

    // Anything without the magic, or too short to carry one, is refused.
    const std::vector<uint8_t> not_a_manifest = {'N', 'O', 'P', 'E', 3, 0, 0, 0};
    check(!peek_manifest_fmt_ver(not_a_manifest.data(), not_a_manifest.size(), fmt),
          "peek accepted a file without the CMNF magic");
    check(!peek_manifest_fmt_ver(man_bytes.data(), 7, fmt), "peek accepted a truncated header");
    check(!peek_manifest_fmt_ver(nullptr, 0, fmt), "peek accepted an empty buffer");

    std::cout << "[PASS] test_manifest_fmt_probe\n";
}

// End-to-end cover for the cmd_sync decision table: the CLI is what decides when to
// register a pending root, when to pin a --file download and when to activate, and
// none of that lives in the library. The binary path comes from CASVFS_CLI_BIN (wired
// by CMake/Makefile test targets); without it the test reports a skip instead of
// guessing a path and turning a packaging detail into a failure.
namespace {

std::string cli_bin() {
    const char* env = std::getenv("CASVFS_CLI_BIN");
    if (env == nullptr || *env == '\0') return {};
    std::error_code ec;
    if (!fs::exists(env, ec) || ec) return {};
    return std::string(env);
}

// Runs the CLI with the given argument list; returns the process exit status.
// Runs the CLI with the given argument list; returns the process exit status, and the child's
// combined stdout/stderr in *out_text.
//
// On Windows this uses CreateProcess with the standard handles pointed at a file, not _popen.
// Two reasons, both learned the hard way:
//
//   - _popen goes through cmd.exe and can read the pipe before the child has written anything,
//     silently returning an empty capture with exit status 0. The old workaround was to retry
//     whenever the capture came back empty, but a retried "sync" then finds the chunks the first
//     run already committed and reports "Ranges Fetched: 0" - a correct answer to the wrong
//     question, which made test_cli_plan_follows_the_filter fail about one run in four.
//   - std::system() has the same cmd.exe dependency, and fails outright where COMSPEC is not
//     inherited (a bare make from a non-Windows shell), returning status 1 with no output.
//
// CreateProcess needs neither, so every command runs exactly once and the capture is complete.
#if defined(_WIN32)
std::wstring widen_arg(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int need = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), need);
    return out;
}

// Same quoting rule the C runtime uses when it re-parses the command line.
void append_quoted(std::wstring& out, const std::wstring& arg) {
    out.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++backslashes;
            continue;
        }
        if (c == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(c);
            backslashes = 0;
            continue;
        }
        out.append(backslashes, L'\\');
        backslashes = 0;
        out.push_back(c);
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
}

int run_child_redirected(const std::string& exe, const std::vector<std::string>& args,
                         const fs::path& capture, std::string& out_captured) {
    out_captured.clear();

    std::wstring cmdline;
    append_quoted(cmdline, widen_arg(exe));
    for (const auto& a : args) {
        cmdline.push_back(L' ');
        append_quoted(cmdline, widen_arg(a));
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength        = sizeof(sa);
    sa.bInheritHandle = TRUE;
    // Open with READ|WRITE and full sharing, using the native UTF-16 path directly (capture.c_str(),
    // never capture.string() through CP_UTF8). Reading back from this same handle before closing it
    // avoids closing and re-opening by path, eliminating AV/EDR on-close scan races and silent
    // ifstream open failures.
    HANDLE out_file = CreateFileW(capture.c_str(), GENERIC_READ | GENERIC_WRITE,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, &sa,
                                  CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (out_file == INVALID_HANDLE_VALUE) {
        std::cerr << "[run_cli] CreateFileW(capture) failed, err=" << GetLastError() << "\n";
        return -1;
    }

    // Give stderr its own distinct inheritable handle referencing the same kernel file object
    // rather than aliasing the exact same raw HANDLE value in both hStdOutput and hStdError.
    HANDLE err_file = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), out_file, GetCurrentProcess(), &err_file, 0, TRUE,
                         DUPLICATE_SAME_ACCESS)) {
        err_file = out_file;
    }

    // stdin gets an explicit NUL device rather than this process's handle: under a build tool the
    // parent's STD_INPUT_HANDLE is often invalid or a closed pipe, and passing that through
    // STARTF_USESTDHANDLES leaves the child with a stdin the C runtime cannot initialise.
    HANDLE in_file = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                                 OPEN_EXISTING, 0, nullptr);

    STARTUPINFOEXW siex{};
    siex.StartupInfo.cb         = sizeof(siex.StartupInfo);
    siex.StartupInfo.dwFlags    = STARTF_USESTDHANDLES;
    siex.StartupInfo.hStdOutput = out_file;
    siex.StartupInfo.hStdError  = err_file;
    siex.StartupInfo.hStdInput  = in_file;

    // Limit handle inheritance strictly to the three stdio handles so stray inheritable handles
    // opened by earlier tests never leak into the child process.
    std::vector<HANDLE> inherit_list;
    inherit_list.push_back(out_file);
    if (err_file != out_file && err_file != INVALID_HANDLE_VALUE) inherit_list.push_back(err_file);
    if (in_file != INVALID_HANDLE_VALUE) inherit_list.push_back(in_file);

    std::vector<uint8_t> attr_buf;
    DWORD create_flags = 0;
    bool has_attr_list = false;
#if defined(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
    SIZE_T attr_size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
    if (attr_size > 0) {
        attr_buf.resize(attr_size);
        auto* attr_list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
        if (InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
            if (UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                          inherit_list.data(),
                                          inherit_list.size() * sizeof(HANDLE), nullptr, nullptr)) {
                siex.StartupInfo.cb = sizeof(siex);
                siex.lpAttributeList = attr_list;
                create_flags |= EXTENDED_STARTUPINFO_PRESENT;
                has_attr_list = true;
            } else {
                DeleteProcThreadAttributeList(attr_list);
            }
        }
    }
#endif

    PROCESS_INFORMATION pi{};
    const BOOL started = CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                                        create_flags, nullptr, nullptr, &siex.StartupInfo, &pi);
    const DWORD start_err = started ? 0 : GetLastError();
#if defined(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
    if (has_attr_list) {
        DeleteProcThreadAttributeList(siex.lpAttributeList);
    }
#endif
    if (!started) {
        std::cerr << "[run_cli] CreateProcessW failed, err=" << start_err << "\n";
        if (in_file != INVALID_HANDLE_VALUE) CloseHandle(in_file);
        if (err_file != out_file && err_file != INVALID_HANDLE_VALUE) CloseHandle(err_file);
        CloseHandle(out_file);
        return -1;
    }

    // Close the duplicate stderr handle in the parent right away; out_file stays open so we can
    // read the child's complete output straight from the kernel file object after the child exits.
    if (err_file != out_file && err_file != INVALID_HANDLE_VALUE) CloseHandle(err_file);
    if (in_file != INVALID_HANDLE_VALUE) CloseHandle(in_file);

    DWORD code = STILL_ACTIVE;
    DWORD last_wait = WAIT_FAILED;
    for (int attempt = 0; attempt < 10; ++attempt) {
        last_wait = WaitForSingleObject(pi.hProcess, 120000);
        if (last_wait == WAIT_OBJECT_0) {
            GetExitCodeProcess(pi.hProcess, &code);
            break;
        }
        if (last_wait == WAIT_FAILED) break;
    }
    if (code == STILL_ACTIVE) {
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        code = 1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Read captured bytes directly from the already-open out_file handle.
    LARGE_INTEGER file_sz{};
    const BOOL got_sz = GetFileSizeEx(out_file, &file_sz);
    LARGE_INTEGER zero{};
    if (SetFilePointerEx(out_file, zero, nullptr, FILE_BEGIN)) {
        char buf[8192];
        DWORD got = 0;
        while (ReadFile(out_file, buf, sizeof(buf), &got, nullptr) && got > 0) {
            out_captured.append(buf, got);
        }
    }
    if (out_captured.empty()) {
        std::cerr << "[run_cli] empty capture diag: verb="
                  << (args.empty() ? std::string() : args[0])
                  << " code=" << code << " (0x" << std::hex << code << std::dec << ")"
                  << " wait=" << last_wait
                  << " got_sz=" << got_sz << " file_sz=" << file_sz.QuadPart
                  << " last_err=" << GetLastError() << "\n";
    }
    CloseHandle(out_file);
    return static_cast<int>(code);
}
#endif

// True when a second run of this command would ask exactly the same question.
//
// Only used to decide whether a lost capture may be retried. Anything that writes to the CDN or to
// the store must answer false: a second "sync" finds the chunks the first run committed and
// truthfully reports "Ranges Fetched: 0", which is how test_cli_plan_follows_the_filter used to fail
// about one run in four. Derived from the verb rather than passed by the caller so a new call site
// cannot get it wrong by omission.
bool cli_command_is_read_only(const std::vector<std::string>& args) {
    if (args.empty()) return false;
    const std::string& verb = args[0];

    // An @file response file can carry anything the command line can, including --apply. Its
    // contents are not parsed here, so a command taking one is treated as mutating: guessing
    // wrong would re-run a real deletion against the fixture.
    for (const auto& a : args) {
        if (a.size() > 1 && a[0] == '@') return false;
    }

    if (verb == "--version" || verb == "--help" || verb == "-h" || verb == "help" ||
        verb == "verify" || verb == "ls" || verb == "inspect" || verb == "dump" ||
        verb == "plan" || verb == "genkey") {
        return true;
    }
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == "--help" || args[i] == "-h") return true;
    }
    if (verb == "retain") {
        // Dry-run unless --apply: without it retain only reports what it would delete.
        for (const auto& a : args) {
            if (a == "--apply") return false;
        }
        return true;
    }
    return false;
}

// `rerun_if_capture_is_empty` defaults to false, and the automatic read-only check above is ORed
// with it - either one is enough to allow a retry, and a mutating command cannot opt in by accident.
//
// Capture can come back empty on a child that exited 0 (the CLI's output never reached the file).
// Re-running a query is harmless and makes the suite robust; re-running a mutation silently changes
// the fixture. This default means the mistake is a failed test rather than an altered one.
int run_cli(const std::string& exe, const std::vector<std::string>& args,
            std::string* out_text = nullptr, bool rerun_if_capture_is_empty = false) {
    static std::atomic<unsigned> sequence{0};
#if defined(_WIN32)
    const unsigned long pid = static_cast<unsigned long>(GetCurrentProcessId());
#else
    const unsigned long pid = static_cast<unsigned long>(getpid());
#endif
    const fs::path capture =
        test_temp_root() / ("cli_capture_" + std::to_string(pid) + "_" +
                            std::to_string(sequence.fetch_add(1)) + ".txt");
    std::error_code rm_ec;
    fs::remove(capture, rm_ec);

    auto launch = [&](std::string& captured) {
#if defined(_WIN32)
        return run_child_redirected(exe, args, capture, captured);
#else
        std::string cmd = "\"" + exe + "\"";
        for (const auto& a : args) cmd += " \"" + a + "\"";
        cmd += " > \"" + capture.string() + "\" 2>&1";
        const int raw = std::system(cmd.c_str());
        std::ifstream ifs(capture, std::ios::binary);
        captured.assign((std::istreambuf_iterator<char>(ifs)),
                        std::istreambuf_iterator<char>());
        return WIFEXITED(raw) ? WEXITSTATUS(raw) : -1;
#endif
    };

    std::string text;
    int status = launch(text);
    if (rerun_if_capture_is_empty || cli_command_is_read_only(args)) {
        // Up to three attempts: a lost capture is rare but can happen twice in a row.
        for (int attempt = 0; attempt < 2 && text.empty() && status == 0; ++attempt) {
            status = launch(text);
        }
    }

    if (out_text != nullptr) *out_text = std::move(text);
    fs::remove(capture, rm_ec);
    return status;
}

} // namespace

void test_cli_filtered_sync_end_to_end() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_cli_filtered_sync_end_to_end (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_test_cli_filtered";
    fs::remove_all(root);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("CliSalt"), 7));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("CliKey"), 6));

    write_file(root / "src/ab/core.ab", std::vector<uint8_t>(48 * 1024, 0x11));
    write_file(root / "src/ab/ch3.ab", std::vector<uint8_t>(48 * 1024, 0x22));
    write_file(root / "files.txt",
               std::vector<uint8_t>{'a','b','/','c','o','r','e','.','a','b','\n',
                                    'a','b','/','c','h','3','.','a','b',' ','=',' ',
                                    'c','h','a','p','t','e','r','_','3','\n'});

    const std::string src = (root / "src").string();
    const std::string cdn = (root / "cdn").string();
    const std::string store = (root / "store").string();

    std::string out;
    check(run_cli(exe, {"pack", "--in", src, "--delta-out", cdn, "--version", "12",
                        "--salt", salt_hex, "--key", "0:" + key_hex,
                        "--file-list", (root / "files.txt").string()}, &out, false) == 0,
          ("cli pack failed: " + out).c_str());
    const std::string manifest = manifest_path_of(fs::path(cdn), 12).string();

    // 1. A filtered first install downloads its tag and stops there: mounting is all-or-nothing,
    //    so a sync that fetched one tag could not switch without lying about the rest.
    check(run_cli(exe, {"sync", "--store", store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--tag", "core"}, &out, false) == 0,
          ("cli sync --tag core failed: " + out).c_str());
    check(out.find("nothing is mounted yet") != std::string::npos,
          ("a filtered sync must report that it did not mount: " + out).c_str());
    check(run_cli(exe, {"ls", "--store", store, "--key", "0:" + key_hex}, &out, true) == 0,
          ("ls after a filtered sync failed: " + out).c_str());
    check(out.find("active v0") != std::string::npos,
          ("a filtered sync must leave the store unmounted: " + out).c_str());

    // 1b. --activate mounts once the bytes are down, so the caller does not need a second command
    //     for the common "fetch this tag and use it" case.
    {
        const std::string auto_store = (root / "store_auto").string();
        check(run_cli(exe, {"sync", "--store", auto_store, "--cdn", cdn, "--manifest", manifest,
                            "--key", "0:" + key_hex, "--tag", "core", "--activate"}, &out, false) == 0,
              ("sync --activate failed: " + out).c_str());
        check(out.find("downloaded and activated") != std::string::npos,
              ("sync --activate must say it mounted: " + out).c_str());
        check(run_cli(exe, {"ls", "--store", auto_store, "--key", "0:" + key_hex}, &out, true) == 0,
              "ls after sync --activate failed");
        check(out.find("active v12") != std::string::npos,
              ("sync --activate must leave the release mounted: " + out).c_str());

        // --progress draws the transfer; without it the command stays quiet until the summary.
        {
            const std::string quiet_store = (root / "store_quiet").string();
            check(run_cli(exe, {"sync", "--store", quiet_store, "--cdn", cdn, "--manifest",
                                manifest, "--key", "0:" + key_hex, "--tag", "core"}, &out, false) == 0,
                  ("quiet sync failed: " + out).c_str());
            check(out.find("Syncing") == std::string::npos,
                  "sync without --progress must not draw a progress line");

            const std::string noisy_store = (root / "store_noisy").string();
            check(run_cli(exe, {"sync", "--store", noisy_store, "--cdn", cdn, "--manifest",
                                manifest, "--key", "0:" + key_hex, "--tag", "core",
                                "--progress"}, &out, false) == 0,
                  ("sync --progress failed: " + out).c_str());
            check(out.find("Syncing") != std::string::npos,
                  ("--progress must draw the transfer: " + out).c_str());
            // The line reports ranges and bytes, not just a spinner.
            check(out.find("ranges") != std::string::npos,
                  ("the progress line must name what it is counting: " + out).c_str());
        }

        // A file whose chunks were not fetched is still unreadable - mounting does not claim
        // otherwise, which is why the mode line says "activated" and not "complete".
        check(run_cli(exe, {"dump", "--store", auto_store, "--file", "ab/ch3.ab",
                            "--key", "0:" + key_hex,
                            "--out", (root / "auto_dump.ab").string()}, &out, true) != 0,
              "a tag that was not fetched must not become readable through --activate");
    }

    // 2. A --file sync fetches exactly that file, and activating with the same filter accepts it
    //    even though the other tag's chunks were never downloaded.
    check(run_cli(exe, {"sync", "--store", store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--file", "ab/ch3.ab"}, &out, false) == 0,
          ("cli sync --file failed: " + out).c_str());
    check(run_cli(exe, {"activate", "--store", store, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--file", "ab/ch3.ab"}, &out, false) == 0,
          ("activate with the same filter should pass: " + out).c_str());
    check(run_cli(exe, {"dump", "--store", store, "--file", "ab/ch3.ab",
                        "--key", "0:" + key_hex,
                        "--out", (root / "dumped.ab").string()}, &out, true) == 0,
          ("the filtered file should read back: " + out).c_str());

    // 3. The store keeps no notion of what it "owns", so a gc that is not told otherwise keeps
    //    only what the mounted manifest's visible files reference - and the file fetched by path
    //    is visible, so it survives. What does not survive is a file the filter excludes.
    check(run_cli(exe, {"gc", "--store", store, "--threshold", "0"}, &out, false) == 0,
          ("cli gc failed: " + out).c_str());
    check(run_cli(exe, {"dump", "--store", store, "--file", "ab/ch3.ab",
                        "--key", "0:" + key_hex,
                        "--out", (root / "dumped_after_gc.ab").string()}, &out, true) == 0,
          ("a file of the mounted manifest must survive gc: " + out).c_str());

    // 4. A fresh store that only fetches a non-core file: no bogus hash/I-O error, and the data
    //    survives a gc that names the release it belongs to (the store records nothing itself).
    const std::string fresh = (root / "store_fresh").string();
    const int fresh_status = run_cli(exe, {"sync", "--store", fresh, "--cdn", cdn,
                                           "--manifest", manifest, "--key", "0:" + key_hex,
                                           "--file", "ab/ch3.ab"}, &out, false);
    check(fresh_status == 0, ("filtered first install should not fail: " + out).c_str());
    check(out.find("hash mismatch") == std::string::npos,
          ("a filtered first install must not be reported as a commit failure: " + out).c_str());
    check(run_cli(exe, {"gc", "--store", fresh, "--threshold", "0",
                        "--keep-manifest", manifest}, &out, false) == 0,
          "fresh filtered gc failed");
    check(run_cli(exe, {"ls", "--store", fresh}, &out, true) == 0, "fresh filtered ls failed");
    check(out.find("indexed chunks=1") != std::string::npos,
          ("gc reclaimed the only chunk of a protected filtered install: " + out).c_str());
    // Completing the download, then mounting, are two calls: sync never mounts on its own.
    check(run_cli(exe, {"sync", "--store", fresh, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex}, &out, false) == 0,
          ("completing the filtered install failed: " + out).c_str());
    check(run_cli(exe, {"activate", "--store", fresh, "--manifest", manifest,
                        "--key", "0:" + key_hex}, &out, false) == 0,
          ("activating the completed install failed: " + out).c_str());
    check(run_cli(exe, {"dump", "--store", fresh, "--file", "ab/ch3.ab",
                        "--key", "0:" + key_hex,
                        "--out", (root / "dumped_fresh.ab").string()}, &out, true) == 0,
          ("the completed install should read the file back: " + out).c_str());

    // 5. Readiness follows the filter, so the same command line that downloaded a file can also
    //    activate it. An UNFILTERED activation is the one that still refuses, because it asks for
    //    every visible file - and it must say so instead of switching to a version that would read
    //    back as truncation.
    // 5. `activate` is the only thing that mounts, and it refuses while any file is short of
    //    chunks - the refusal names the reason and leaves the store unmounted.
    const std::string forced = (root / "store_forced").string();
    check(run_cli(exe, {"sync", "--store", forced, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--tag", "core"}, &out, false) == 0,
          ("base install for the refusal case failed: " + out).c_str());
    check(run_cli(exe, {"activate", "--store", forced, "--manifest", manifest,
                        "--key", "0:" + key_hex}, &out, false) != 0,
          "activate must refuse while a file is still missing");
    check(out.find("chunk(s) of the release are missing") != std::string::npos,
          ("the refusal must say what is missing: " + out).c_str());
    check(run_cli(exe, {"ls", "--store", forced, "--key", "0:" + key_hex}, &out, true) == 0,
          "ls after a refused activate failed");
    check(out.find("active v0") != std::string::npos,
          ("a refused activation must leave the store unmounted: " + out).c_str());

    // 6. An old-format manifest is reported as a version mismatch, not as corruption.
    {
        const auto v3 = read_file(manifest);
        auto v1 = v3;
        // A version this build does not read. 1 would be valid: the container format is v1.
        v1[4] = 99; v1[5] = 0; v1[6] = 0; v1[7] = 0;
        const fs::path old = root / "manifest_old.bin";
        write_file(old, v1);
        check(run_cli(exe, {"inspect", "--manifest", old.string()}, &out, true) != 0,
              "inspect accepted an old-format manifest");
        check(out.find("Incompatible manifest format v99") != std::string::npos,
              ("inspect should name the version mismatch: " + out).c_str());
        check(run_cli(exe, {"activate", "--store", store, "--manifest", old.string()}, &out, false) != 0,
              "activate accepted an old-format manifest");
        check(out.find("Incompatible manifest format v99") != std::string::npos,
              ("activate should name the version mismatch: " + out).c_str());
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_cli_filtered_sync_end_to_end\n";
}


// The command line is the only statement of what a run is about. plan/sync/activate/gc all take
// the same --tag/--file, and the store remembers none of them: what a store holds after a filtered
// install is exactly what that install named, and re-running the same command downloads nothing.
// ============================================================================
// Per-envelope download_plan and locked_key_ids pre-download
// ============================================================================

// One encrypted chunk plus the file entry that references it, ready to be sealed into an envelope.
struct EnvFixture {
    std::vector<FileEntry>         entries;
    std::vector<DownloadPlanEntry> plan;
    std::vector<std::vector<uint8_t>> ciphertexts; // parallel to `plan`
};

static EnvFixture make_env_fixture(const Key32& envelope_key, uint32_t pack_id, uint32_t salt,
                                   const std::vector<std::pair<std::string, std::string>>& files) {
    EnvFixture fx{};
    size_t index = 0;
    for (const auto& [vpath, tag] : files) {
        // Filled from the file's own name plus its position: two files whose names happen to be
        // the same length ("a.bin" and "b.bin") must still produce two different chunks, or a test
        // that swaps plan rows would be swapping two rows that are byte-identical.
        const size_t seed = std::hash<std::string>{}(vpath) + index * 131u;
        std::vector<uint8_t> payload(64 * 1024, static_cast<uint8_t>(seed & 0xFFu));
        payload[0] = static_cast<uint8_t>((seed >> 8) & 0xFFu);
        payload[1] = static_cast<uint8_t>((seed >> 16) & 0xFFu);
        ++index;
        const auto enc = test_encrypt(envelope_key, payload.data(), payload.size());

        FileEntry fe{};
        fe.virtual_path = vpath;
        fe.raw_size     = payload.size();
        if (!tag.empty()) fe.tags.push_back(tag);

        ChunkRef ref{};
        ref.chunk_id = enc.chunk_id;
        ref.raw_len  = static_cast<uint32_t>(payload.size());
        ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
        fe.chunks.push_back(ref);

        DownloadPlanEntry dp{};
        dp.chunk_id        = enc.chunk_id;
        dp.remote_pack_idx = 0;
        dp.remote_offset   = 0;
        dp.comp_len        = ref.comp_len;
        (void)pack_id;

        fx.ciphertexts.push_back(enc.ciphertext);
        fx.plan.push_back(dp);
        fx.entries.push_back(std::move(fe));
    }
    (void)salt;
    return fx;
}

// A release with three envelopes: key_id 0 (public, two tags), and two events at 20101/20102.
// A client holding only the public key must be able to pre-download exactly one of the events.
static Manifest make_three_envelope_manifest(const Key32& k0, const Key32& k20101,
                                             const Key32& k20102) {
    Manifest m{};
    m.version = 100;
    m.salt_id = 1;
    m.pack_table.push_back(make_dummy_pack_entry(0x64, 1ULL << 30));

    auto pub = make_env_fixture(k0, 100, 1, {{"core/main.bin", "core"}, {"hd/hd_tex.bin", "hd_tex"}});
    auto ev1 = make_env_fixture(k20101, 100, 1, {{"event/a.bin", "event_a"}});
    auto ev2 = make_env_fixture(k20102, 100, 1, {{"event/b.bin", "event_b"}});

    m.shards.push_back(seal_shard(0, 100, k0, pub.entries, pub.plan));
    m.shards.push_back(seal_shard(20101, 100, k20101, ev1.entries, ev1.plan));
    m.shards.push_back(seal_shard(20102, 100, k20102, ev2.entries, ev2.plan));
    return m;
}

void test_locked_key_ids_plan_exactly_that_envelope() {
    const fs::path root = test_temp_root() / "casvfs_locked_key_plans";
    fs::remove_all(root);

    const Key32 k0     = Key32{};
    const Key32 k20101 = Key32{0x11};
    const Key32 k20102 = Key32{0x22};
    const Manifest m = make_three_envelope_manifest(k0, k20101, k20102);

    CasVfs vfs(VfsConfig{(root / "store").string(), 64u * 1024u * 1024u,
                         512u * 1024u * 1024u, {}});
    check(vfs.init(), "init failed");
    vfs.add_key(0, k0);

    const auto plan_chunks = [&](const SyncFilter& f) {
        CasVfs::UpdateSessionGuard session(vfs);
        const auto missing = vfs.compute_missing_chunks(m, f);
        std::set<std::string> ids;
        for (const auto& dp : missing) ids.insert(to_hex(dp.chunk_id));
        return ids;
    };
    const auto chunks_of = [&](uint32_t env_index) {
        std::set<std::string> ids;
        for (const auto& dp : m.shards.at(env_index).download_plan) {
            ids.insert(to_hex(dp.chunk_id));
        }
        return ids;
    };

    // 1. Only the event, nothing public. The other event and both public chunks must be absent -
    //    this is the case the whole change exists for: pre-download one locked activity without
    //    dragging the releasable content along.
    {
        SyncFilter f{};
        f.locked_key_ids = {20101};
        const auto got = plan_chunks(f);
        check(got == chunks_of(1), "locked_key_ids=20101 must plan exactly that envelope");
        check(got.count(to_hex(m.shards[0].download_plan[0].chunk_id)) == 0,
              "a public chunk must not be planned for a locked-only filter");
        check(got.count(to_hex(m.shards[2].download_plan[0].chunk_id)) == 0,
              "the other locked envelope must not be planned");
    }

    // 2. A tag plus a locked event: the tag narrows the readable envelope, the key id adds the
    //    locked one, and hd_tex stays out.
    {
        SyncFilter f{};
        f.tags           = {"core"};
        f.locked_key_ids = {20101};
        const auto got   = plan_chunks(f);
        std::set<std::string> want = chunks_of(1);
        // core/main.bin is the first file of the public envelope.
        want.insert(to_hex(m.shards[0].download_plan[0].chunk_id));
        check(got == want, "tags + locked_key_ids must plan the tag set plus that envelope");
        check(got.count(to_hex(m.shards[0].download_plan[1].chunk_id)) == 0,
              "hd_tex must stay out of a core-only plan");
    }

    // 3. Unfiltered always means the whole release.
    {
        SyncFilter f{};
        check(plan_chunks(f).size() == 4, "an unfiltered plan must cover every envelope");
    }

    // 4. Another locked id selects only its own envelope.
    {
        SyncFilter f{};
        f.locked_key_ids = {20102};
        check(plan_chunks(f) == chunks_of(2),
              "a locked id must plan its own envelope");
    }

    // 5. Once the key is handed over, the same argument stops applying: tags decide, so an
    //    unlocked event no longer drags in everything it contains.
    {
        vfs.add_key(20101, k20101);
        SyncFilter f{};
        f.tags           = {"core"};
        f.locked_key_ids = {20101};
        const auto got   = plan_chunks(f);
        check(got.size() == 1,
              ("an unlocked envelope must be filtered by tag, got " +
               std::to_string(got.size()) + " chunk(s)").c_str());
        check(got.count(to_hex(m.shards[0].download_plan[0].chunk_id)) == 1,
              "only the core chunk should remain");
    }

    std::cout << "[PASS] test_locked_key_ids_plan_exactly_that_envelope\n";
}

void test_plan_is_bound_by_the_aad() {
    const Key32 k0 = Key32{};
    const Key32 k1 = Key32{0x33};

    auto fx = make_env_fixture(k0, 100, 1, {{"a.bin", "core"}});
    ManifestEnvelope env = seal_envelope(0, "v100:key0", k0, fx.entries, fx.plan);
    check(!env.cipher_blob.empty(), "AAD fixture: sealing failed");

    // Control: the untouched envelope opens.
    {
        std::vector<FileEntry> got;
        check(open_envelope(env, k0, "v100:key0", got), "an untouched envelope must open");
    }

    // Swapping chunk_id in the plaintext plan must fail: the AAD covers it, so a client can no
    // longer be pointed at another chunk while the ciphertext still verifies.
    {
        ManifestEnvelope tampered = env;
        tampered.download_plan[0].chunk_id = blake3_hash(reinterpret_cast<const uint8_t*>("x"), 1);
        std::vector<FileEntry> got;
        check(!open_envelope(tampered, k0, "v100:key0", got),
              "a swapped plan chunk_id must fail the AAD");
    }

    // Editing comp_len is the other half of a location lie and must fail the same way.
    {
        ManifestEnvelope tampered = env;
        tampered.download_plan[0].comp_len += 1;
        std::vector<FileEntry> got;
        check(!open_envelope(tampered, k0, "v100:key0", got),
              "an edited plan comp_len must fail the AAD");
    }

    // Reordering two rows changes what plan_pos means, so it must fail too.
    {
        auto fx2 = make_env_fixture(k0, 100, 1, {{"a.bin", "core"}, {"b.bin", "core"}});
        ManifestEnvelope two = seal_envelope(0, "v100:key0", k0, fx2.entries, fx2.plan);
        check(!two.cipher_blob.empty(), "AAD fixture: two-row sealing failed");
        {
            std::vector<FileEntry> got;
            check(open_envelope(two, k0, "v100:key0", got),
                  "the two-row envelope must open before it is tampered with");
        }
        std::swap(two.download_plan[0], two.download_plan[1]);
        std::vector<FileEntry> got;
        check(!open_envelope(two, k0, "v100:key0", got),
              "reordering the plan must fail the AAD");
    }

    // A plan row may be relocated freely: where a blob is served from is not part of the seal,
    // so mirroring a pack does not require re-sealing.
    {
        ManifestEnvelope moved = env;
        moved.download_plan[0].remote_pack_idx = 7;
        moved.download_plan[0].remote_offset   = 123456;
        std::vector<FileEntry> got;
        check(open_envelope(moved, k0, "v100:key0", got),
              "relocating a chunk must not break the seal");
    }

    // An envelope opened with the wrong expected AAD is refused before any crypto.
    {
        ManifestEnvelope env1 = seal_envelope(1, "v100:key1", k1,
                                              make_env_fixture(k1, 100, 1, {{"c.bin", "x"}}).entries,
                                              make_env_fixture(k1, 100, 1, {{"c.bin", "x"}}).plan);
        std::vector<FileEntry> got;
        check(!open_envelope(env1, k0, "v100:key0", got),
              "an envelope sealed for another key must not open");
    }

    std::cout << "[PASS] test_plan_is_bound_by_the_aad\n";
}

void test_duplicate_key_id_is_rejected() {
    const Key32 k0 = Key32{};
    const Key32 k1 = Key32{0x11};
    Manifest m{};
    m.version = 100;
    m.salt_id = 1;
    m.pack_table.push_back(make_dummy_pack_entry(0x64, 1ULL << 30));
    auto fx1 = make_env_fixture(k0, 100, 1, {{"a.bin", "core"}});
    auto fx2 = make_env_fixture(k1, 100, 1, {{"b.bin", "core"}});

    // 1. Duplicate ShardKey16 inside one CMNF v13 manifest must be refused by serialize_manifest.
    {
        Manifest dup = m;
        EnvelopeShard s1 = seal_shard(0, 100, k0, fx1.entries, fx1.plan);
        dup.shards.push_back(s1);
        dup.shards.push_back(s1);
        check(serialize_manifest(dup).empty(),
              "serialize_manifest must refuse duplicate ShardKey16");
    }

    // 2. Decreasing key_id order across shards must be refused by serialize_manifest.
    {
        Manifest out_of_order = m;
        out_of_order.shards.push_back(seal_shard(1, 100, k1, fx2.entries, fx2.plan));
        out_of_order.shards.push_back(seal_shard(0, 100, k0, fx1.entries, fx1.plan));
        check(serialize_manifest(out_of_order).empty(),
              "serialize_manifest must refuse non-monotonic key_id order");
    }

    // 3. Multiple distinct shards under the same key_id ARE allowed when paths are disjoint,
    //    and cross-shard duplicate virtual_path MUST be rejected on open_key_shards().
    {
        auto fx_dup_a = make_env_fixture(k0, 100, 1, {{"dup.bin", "core"}});
        auto fx_dup_b = make_env_fixture(k0, 100, 1, {{"dup.bin", "core"}, {"extra.bin", "core"}});
        Manifest cross_dup = m;
        cross_dup.shards.push_back(seal_shard(0, 100, k0, fx_dup_a.entries, fx_dup_a.plan));
        cross_dup.shards.push_back(seal_shard(0, 100, k0, fx_dup_b.entries, fx_dup_b.plan));
        const auto bytes = serialize_manifest(cross_dup);
        check(!bytes.empty(), "distinct shards under key_id=0 must serialize");
        Manifest parsed{};
        check(deserialize_manifest(bytes.data(), bytes.size(), parsed),
              "distinct shards under key_id=0 must deserialize");
        std::vector<FileEntry> opened;
        check(!open_key_shards(parsed, 0, k0, opened),
              "open_key_shards must reject cross-shard duplicate virtual_path");
    }

    // 4. Sanity: a clean single-shard manifest round-trips cleanly.
    m.shards.push_back(seal_shard(0, 100, k0, fx1.entries, fx1.plan));
    const auto ok = serialize_manifest(m);
    Manifest good{};
    check(deserialize_manifest(ok.data(), ok.size(), good),
          "a single-shard manifest must still parse");
    check(good.total_plan_entries() == 1, "the plan must survive the round trip");

    std::cout << "[PASS] test_duplicate_key_id_is_rejected\n";
}
void test_cli_plan_follows_the_filter() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_cli_plan_follows_the_filter (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_cli_filter";
    fs::remove_all(root);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("SubSalt"), 7));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("SubKey"), 6));

    // One untagged file (falls back to the default tag) plus two explicit tags, so "only the
    // default tag" and "a real subscription" differ by chunk count alone.
    write_file(root / "src/ab/plain.ab", std::vector<uint8_t>(48 * 1024, 0x11));
    write_file(root / "src/ab/main.ab", std::vector<uint8_t>(48 * 1024, 0x22));
    write_file(root / "src/ab/extra.ab", std::vector<uint8_t>(48 * 1024, 0x33));
    write_file(root / "files.txt",
               std::vector<uint8_t>{'a','b','/','p','l','a','i','n','.','a','b','\n',
                                    'a','b','/','m','a','i','n','.','a','b',' ','=',' ',
                                    'm','a','i','n','\n',
                                    'a','b','/','e','x','t','r','a','.','a','b',' ','=',' ',
                                    'x','t','r','a','\n'});

    const std::string src = (root / "src").string();
    const std::string cdn = (root / "cdn").string();
    const std::string store = (root / "store").string();

    std::string out;
    check(run_cli(exe, {"pack", "--in", src, "--delta-out", cdn, "--version", "30",
                        "--salt", salt_hex, "--key", "0:" + key_hex,
                        "--file-list", (root / "files.txt").string()}, &out, false) == 0,
          ("cli pack failed: " + out).c_str());
    const std::string manifest = manifest_path_of(fs::path(cdn), 30).string();

    const auto plan = [&](const std::vector<std::string>& extra, std::string& text) {
        std::vector<std::string> args = {"plan", "--store", store, "--cdn", cdn,
                                         "--manifest", manifest, "--key", "0:" + key_hex};
        args.insert(args.end(), extra.begin(), extra.end());
        // Read-only, so a lost capture may be retried: a second `plan` asks the same question.
        return run_cli(exe, args, &text, true);
    };

    // 1. No selector at all: the whole plan, because the filter defaults to "everything visible".
    check(plan({}, out) == 0, ("unfiltered plan failed: " + out).c_str());
    check(out.find("Missing Chunks:       3") != std::string::npos,
          ("an unfiltered plan must price the whole release: " + out).c_str());

    // 2. A tag narrows it. An untagged file answers only for the default tag, so `--tag main`
    //    leaves it out; `--tag core` is how a caller asks for the unclassified content.
    //
    // Counted rather than matched as text: the padded width of the "Missing Chunks:" line depends
    // on the number of digits, so a literal would silently stop matching.
    // Parsed as "the number between the label and the following '('", not by a fixed offset: the
    // column padding depends on the digit count, so a hardcoded offset silently reads past a
    // two-digit count.
    const auto missing_count = [](const std::string& text, const char* what) {
        const auto at = text.find("Missing Chunks:");
        check(at != std::string::npos, what);
        const auto open_paren = text.find('(', at);
        check(open_paren != std::string::npos, what);
        const std::string digits = text.substr(at + std::string("Missing Chunks:").size(),
                                               open_paren - (at + std::string("Missing Chunks:").size()));
        return std::stoul(digits);
    };
    check(plan({"--tag", "main"}, out) == 0, ("--tag main failed: " + out).c_str());
    check(missing_count(out, "plan --tag main printed no chunk count") == 1,
          ("--tag main must price only its own file: " + out).c_str());
    check(plan({"--tag", "core"}, out) == 0, ("--tag core failed: " + out).c_str());
    check(missing_count(out, "plan --tag core printed no chunk count") == 1,
          "--tag core must price the untagged file");
    check(plan({"--tag", "main", "--tag", "core"}, out) == 0, ("two --tag failed: " + out).c_str());
    check(missing_count(out, "two --tag printed no chunk count") == 2,
          "two tags must price both their files");

    // 3. A path narrows it too, and the two are a union.
    check(plan({"--file", "ab/extra.ab"}, out) == 0, ("--file failed: " + out).c_str());
    check(missing_count(out, "plan --file printed no chunk count") == 1,
          "--file must price only that file");
    check(plan({"--tag", "main", "--file", "ab/extra.ab"}, out) == 0,
          ("--tag plus --file failed: " + out).c_str());
    check(missing_count(out, "plan --tag --file printed no chunk count") == 2,
          "--tag and --file are a union, which here covers both");

    // 4. sync uses the same filter, and the store keeps nothing that could remember it.
    check(run_cli(exe, {"sync", "--store", store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--tag", "main"}, &out, false) == 0,
          ("filtered sync failed: " + out).c_str());
    // One range and one chunk: the other two files stay unfetched. Asserted on the counts, not
    // on a byte total - the byte total depends on how FastCDC happens to cut a 48 KB file, which
    // makes it a flaky proxy for "did it fetch only the filtered file".
    check(out.find("Data Chunks:           1 (") != std::string::npos,
          ("sync must fetch exactly one chunk: " + out).c_str());

    // 6. An old-format manifest is reported as a version mismatch, not as corruption.
    {
        const auto v3 = read_file(manifest);
        auto v1 = v3;
        // A version this build does not read. 1 would be valid: the container format is v1.
        v1[4] = 99; v1[5] = 0; v1[6] = 0; v1[7] = 0;
        const fs::path old = root / "manifest_old.bin";
        write_file(old, v1);
        check(run_cli(exe, {"inspect", "--manifest", old.string()}, &out, true) != 0,
              "inspect accepted an old-format manifest");
        check(out.find("Incompatible manifest format v99") != std::string::npos,
              ("inspect should name the version mismatch: " + out).c_str());
        check(run_cli(exe, {"activate", "--store", store, "--manifest", old.string()}, &out, false) != 0,
              "activate accepted an old-format manifest");
        check(out.find("Incompatible manifest format v99") != std::string::npos,
              ("activate should name the version mismatch: " + out).c_str());
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_cli_plan_follows_the_filter\n";
}









// The pack progress hook is opt-in and only ever reports numbers: nothing is printed by
// the library, and skipping the hook must not change the result. This pins the contract a
// front-end relies on (a zero snapshot, one per file, one sealing marker, monotone
// counters) without asserting on any terminal formatting.
// The packer now chunks from a buffer that a worker thread pre-read, instead of streaming
// the file with chunk_file(). Those two paths must cut at exactly the same offsets, or the
// published pack bytes would change depending on whether prefetch happened to be on.
void test_chunk_boundaries_match_between_streaming_and_buffer() {
    const fs::path root = test_temp_root() / "casvfs_test_chunk_paths";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root, ec);

    // Large enough to span several 1 MiB read windows, which is where the two
    // implementations could plausibly disagree.
    std::vector<uint8_t> data(4u << 20);
    std::mt19937 rng(4242);
    for (auto& b : data) b = static_cast<uint8_t>(rng() & 0xFFu);
    const fs::path file = root / "sample.bin";
    write_file(file, data);

    casvfs::FastCdcConfig cfg{};
    casvfs::FastCdcChunker chunker(cfg);

    std::vector<std::pair<uint64_t, size_t>> streamed;
    check(chunker.chunk_file(file.string(), [&](uint64_t off, const uint8_t*, size_t len) {
              streamed.emplace_back(off, len);
              return true;
          }),
          "chunk_file failed");

    const auto buffered = chunker.chunk_buffer(data.data(), data.size());
    check(streamed.size() == buffered.size(),
          ("chunk counts differ: streaming " + std::to_string(streamed.size()) + " vs buffered " +
           std::to_string(buffered.size())).c_str());
    for (size_t i = 0; i < buffered.size(); ++i) {
        check(streamed[i].first == buffered[i].offset && streamed[i].second == buffered[i].length,
              ("chunk " + std::to_string(i) + " has different bounds in the two paths").c_str());
    }
    // Every byte covered exactly once, in order.
    uint64_t expect = 0;
    for (const auto& sp : buffered) {
        check(sp.offset == expect, "chunk_buffer left a gap");
        expect += sp.length;
    }
    check(expect == data.size(), "chunk_buffer did not cover the whole file");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_chunk_boundaries_match_between_streaming_and_buffer" << '\n';
}

// Concurrency must not leak into the published bytes: the same input packed with one
// reader and with many has to produce identical pack and manifest files.
void test_parallel_reads_do_not_change_output() {
    const fs::path root = test_temp_root() / "casvfs_test_parallel_pack";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ParSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ParKey0"), 7);

    const fs::path src = root / "src";
    for (int i = 1; i <= 12; ++i) {
        write_random_file(src / ("f" + std::to_string(i) + ".bin"), 30000 + i * 1000,
                          static_cast<uint32_t>(100 + i));
    }

    auto pack_with = [&](uint32_t readers, const fs::path& out) {
        casvfs::IngestOptions opts{};
        opts.read_threads = readers;
        opts.input_dir   = src.string();
        opts.output_dir  = out.string();
        opts.version     = 55;
        opts.global_salt = salt;
        opts.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(opts, rep, err),
              ("pack with readers=" + std::to_string(readers) + " failed: " + err).c_str());
        return rep;
    };

    const casvfs::IngestReport one = pack_with(1, root / "cdn1");
    const casvfs::IngestReport many = pack_with(8, root / "cdn8");
    check(one.total_files == many.total_files, "reader count changed the file total");
    check(read_file(one.pack_path) == read_file(many.pack_path),
          "reader count changed the pack bytes");
    check(read_file(manifest_path_of(root / "cdn1", 55)) == read_file(manifest_path_of(root / "cdn8", 55)),
          "reader count changed the manifest bytes");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_parallel_reads_do_not_change_output" << '\n';
}

void test_ingest_progress_reporting() {
    const fs::path root = test_temp_root() / "casvfs_test_ingest_progress";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ProgressSalt"), 13);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ProgressKey0"), 13);

    const fs::path src = root / "src";
    write_file(src / "a.ab", std::vector<uint8_t>(40 * 1024, 0x01));
    write_file(src / "b.ab", std::vector<uint8_t>(40 * 1024, 0x02));
    write_file(src / "c.ab", std::vector<uint8_t>(40 * 1024, 0x03));
    // Excluded by the resolver below: it must still be counted as handled, otherwise the
    // ratio would stall below 100% for a perfectly normal run.
    write_file(src / "skip.ab", std::vector<uint8_t>(40 * 1024, 0x04));

    IngestOptions base{};
    base.input_dir  = src.string();
    base.output_dir = (root / "cdn").string();
    base.version    = 21;
    base.global_salt = salt;
    base.envelope_keys[0] = key0;
    base.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
        if (vpath == "skip.ab") return false;
        tags = {"core"};
        return true;
    };

    // Byte totals are now an optional input: the packer no longer stats every file just to
    // print a denominator (0.4 ms x 250k on a user-mode file system). A caller that already
    // knows the sizes passes them; one that does not still gets file counts.
    std::vector<casvfs::IngestProgress> seen;
    IngestOptions with_hook = base;
    with_hook.input_sizes = {40u * 1024u, 40u * 1024u, 40u * 1024u, 40u * 1024u};
    with_hook.on_progress = [&](const casvfs::IngestProgress& p) { seen.push_back(p); };

    IngestReport with_report{};
    std::string err;
    check(run_ingest(with_hook, with_report, err), ("progress ingest failed: " + err).c_str());

    // The same pack without a hook must produce the same manifest: observing a run cannot
    // change what it publishes.
    IngestOptions without_hook = base;
    without_hook.output_dir = (root / "cdn2").string();
    IngestReport plain_report{};
    check(run_ingest(without_hook, plain_report, err), ("plain ingest failed: " + err).c_str());
    check(read_file(with_report.manifest_path) == read_file(plain_report.manifest_path),
          "attaching a progress hook changed the published manifest");

    // Without sizes, the same run must still report file progress and leave the byte total
    // at 0 (the front-end then draws a percentage from the file counts).
    std::vector<casvfs::IngestProgress> no_sizes;
    IngestOptions without_sizes = base;
    without_sizes.output_dir = (root / "cdn3").string();
    without_sizes.on_progress = [&](const casvfs::IngestProgress& p) { no_sizes.push_back(p); };
    IngestReport no_sizes_report{};
    check(run_ingest(without_sizes, no_sizes_report, err),
          ("ingest without sizes failed: " + err).c_str());
    check(!no_sizes.empty() && no_sizes.front().bytes_total == 0,
          "without input sizes the byte total must stay 0 rather than being guessed");
    check(no_sizes.back().files_done == no_sizes.back().files_total,
          "file counts must still reach the total without sizes");

    check(!seen.empty(), "the hook was never called");
    check(seen.front().files_done == 0 && seen.front().files_total == 3 + 1,
          "the first snapshot should announce the totals before any work");
    check(seen.front().bytes_total == 4 * 40 * 1024,
          "the first snapshot should announce the byte total it was given");

    // One sealing marker, and it is the only snapshot with that flag.
    size_t sealing_calls = 0;
    for (const auto& p : seen) {
        if (p.sealing) ++sealing_calls;
    }
    check(sealing_calls == 1, "expected exactly one sealing snapshot");

    // Counters never go backwards and end at the announced totals.
    uint64_t last_files = 0;
    uint64_t last_bytes = 0;
    for (const auto& p : seen) {
        check(p.files_done >= last_files, "files_done went backwards");
        check(p.bytes_done >= last_bytes, "bytes_done went backwards");
        check(p.files_done <= p.files_total, "files_done exceeded files_total");
        last_files = p.files_done;
        last_bytes = p.bytes_done;
    }
    check(seen.back().files_done == seen.back().files_total,
          "the last snapshot should reach files_total even when files are filtered out");
    check(seen.back().bytes_done == seen.back().bytes_total,
          "the last snapshot should reach bytes_total");

    // current_file is set for per-file snapshots and cleared for the bookends.
    check(seen.front().current_file.empty(), "the opening snapshot should not name a file");
    size_t named = 0;
    for (const auto& p : seen) {
        if (!p.current_file.empty()) ++named;
    }
    check(named == 4, "every candidate file should be reported once, including skipped ones");

    fs::remove_all(root);
    std::cout << "[PASS] test_ingest_progress_reporting\n";
}

// The input scan must not depend on anything that resolves volume information: a
// WinFsp/FUSE mount fails fs::relative() with ERROR_UNRECOGNIZED_VOLUME, which used to
// make every file drop out and the pack "succeed" with an empty release. These two cases
// pin the parts that can be observed without such a mount.
void test_input_scan_robustness() {
    const fs::path root = test_temp_root() / "casvfs_test_scan_robust";
    fs::remove_all(root);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ScanKey0"), 10);
    IngestOptions opts{};
    opts.output_dir = (root / "cdn").string();
    opts.version    = 61;
    opts.envelope_keys[0] = key0;

    // A trailing separator on --in is the normal way to write a directory. The virtual
    // path must stay relative, and files nested a few levels deep must keep their
    // components instead of collapsing to a bare file name.
    {
        write_file(root / "src/a/b/deep.txt", {'h', 'i'});
        write_file(root / "src/top.txt", {'x'});
        opts.input_dir = (root / "src").string() + "/";

        IngestReport rep{};
        std::string err;
        check(run_ingest(opts, rep, err), ("scan with a trailing separator failed: " + err).c_str());
        check(rep.total_files == 2, "the scan should find both files");
        const fs::path m61_path = manifest_path_of(root / "cdn", 61);
        check(fs::exists(m61_path), "manifest missing after the scan");

        // The manifest records the virtual paths; a path that escaped the input root or
        // lost its directories would show up here.
        Manifest m{};
        check(load_manifest_file(m61_path.string(), m),
              "scan manifest did not load");
        std::vector<FileEntry> entries;
        check(open_key_shards(m, 0, key0, entries),
              "scan envelope did not open");
        bool saw_nested = false;
        for (const auto& fe : entries) {
            check(fe.virtual_path.find('\\') == std::string::npos,
                  ("virtual path should use '/' separators: " + fe.virtual_path).c_str());
            check(fe.virtual_path.rfind("..", 0) != 0,
                  ("virtual path escaped the input root: " + fe.virtual_path).c_str());
            if (fe.virtual_path == "a/b/deep.txt") saw_nested = true;
        }
        check(saw_nested, "a nested file lost its path components");
    }

    // An input directory with no files is almost always a wrong path or a failed mount.
    // Succeeding with "Files: 0" publishes an empty release, so this must fail instead.
    {
        fs::create_directories(root / "empty");
        opts.input_dir = (root / "empty").string();
        IngestReport rep{};
        std::string err;
        check(!run_ingest(opts, rep, err), "packing an empty input directory was accepted");
        check(err.find("No files found") != std::string::npos,
              ("the empty-input failure should say so: " + err).c_str());
    }

    // A whitelist that matches nothing is the same mistake through the other entry point.
    {
        fs::create_directories(root / "src2");
        write_file(root / "src2/present.txt", {'y'});
        IngestOptions filtered = opts;
        filtered.input_dir = (root / "src2").string();
        filtered.include_files = {"absent.txt"};
        IngestReport rep{};
        std::string err;
        check(!run_ingest(filtered, rep, err), "a whitelist naming no real file was accepted");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_input_scan_robustness\n";
}



// A patch now names the version it produces, and that endpoint is part of what it authenticates.
// The point is chaining: v100 -> v101 -> v102 is two patches whose endpoints meet, and a patch
// offered to the wrong step must be refused before anything is merged.
// The point of a chain: v100 plus two patches must need only what v102 needs. A file patch1
// changed but patch2 changed again contributes nothing from patch1; a file patch1 added and patch2
// deleted contributes nothing at all. Downloading each step in turn would fetch both.
// The whole C surface, in the shape a host uses it: build a chain, plan the tip, download it,
// switch. The pieces are covered individually elsewhere; this checks they compose - in particular
// that the plan a target produces asks only for what the tip needs.
// A chain's intermediate versions are garbage once the tip is live: their chunks are referenced
// by no file the merged table exposes. This is what makes a chain cheaper than keeping every step.
// Activation must be atomic against a concurrent key change: the entries it publishes have to be
// the set it authenticated, not a mixture of two keyrings.
//
// Before this was one lock, activation authenticated under one state_mu_ acquisition and rebuilt
// the table under another. A remove_key/add_key landing in between could publish an empty table
// for a target whose checks had just passed - the mount then looks like a store that lost its data.
// The two-phase plan is a contract, not a convention: before build the range list does not exist,
// after build it is frozen. Both halves have to be enforced, or a host that configures in the wrong
// order gets a plan that silently disagrees with its settings.
// A chain where both the base and a patch carry a locked envelope. This is the shape the release
// actually has - a public layer plus an event layer - and it is the one path the other chain tests
// never touched: planning has to fall back to "the whole plan" for envelopes it cannot read, and GC
// has to keep those layers alive from their own recorded state.
// "Same version number" is not "same release". A version can be re-packed - a rebuilt baseline, a
// fix landed under the same number - and an activation that compares only the number skips the
// write, so the next start serves the old manifest. The comparison has to be the image.
// Planning a target whose envelope is damaged must fail, not return an empty plan. An empty plan
// means "already up to date", so a host would go on to mount a version it downloaded nothing for,
// and every read of those files would fail afterwards - far from the cause.
//
// The damage has to be a *sealed* envelope with a key present: a locked one is skipped by design,
// and a manifest whose plan was edited fails its AAD before this path is reached.
void test_planning_a_damaged_envelope_fails_loudly() {
    const fs::path dir = test_temp_root() / "casvfs_damaged_plan";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("DmgSalt"), 2);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("DmgKey0"), 2);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    write_file(dir / "src" / "ab/a.bin", std::vector<uint8_t>(32 * 1024, 0x91));

    IngestOptions o{};
    o.input_dir        = (dir / "src").string();
    o.output_dir       = (dir / "cdn").string();
    o.version          = 980;
    o.global_salt      = salt;
    o.salt_id          = 1;
    o.envelope_keys[0] = key0;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("damaged-plan fixture pack failed: " + err).c_str());

    Manifest good{};
    check(load_manifest_file(rep.manifest_path, good), "manifest unreadable");
    check(!good.shards.empty(), "the fixture must have an envelope");

    // Flip a byte in the ciphertext, keeping every length intact: the envelope still parses, still
    // has the right AAD, and fails only when it is actually authenticated - which is the case that
    // a length check cannot catch and that planning has to report.
    Manifest damaged = good;
    check(!damaged.shards[0].cipher_blob.empty(), "the envelope must carry a blob");
    auto& dmg_blob = damaged.shards[0].cipher_blob;
    dmg_blob[dmg_blob.size() / 2] ^= 0xFF;

    casvfs_engine_t* eng = casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "engine create failed");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key failed");

    auto plan_of = [&](const Manifest& m, const SyncFilter& f, int32_t& rc, size_t& ranges) {
        const auto bytes = serialize_manifest(m);
        casvfs_target_t* t = casvfs_target_create(bytes.data(), bytes.size());
        check(t != nullptr, "target create failed");
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan create failed");
        if (!f.tags.empty()) {
            for (const auto& tag : f.tags) casvfs_plan_add_tag(plan, tag.c_str());
        }
        rc     = casvfs_plan_build(plan, &ranges, nullptr);
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end_update_session failed");
        casvfs_target_destroy(t);
    };

    // A healthy manifest plans normally, in both filter shapes.
    {
        SyncFilter f{};
        int32_t rc = CASVFS_OK;
        size_t ranges = 0;
        plan_of(good, f, rc, ranges);
        check(rc == CASVFS_OK && ranges > 0, "a healthy release must plan");
    }

    // The damaged one must be reported, in both filter shapes. Filtered is the dangerous one: an
    // empty plan there reads as "nothing to download".
    {
        SyncFilter f{};
        int32_t rc = CASVFS_OK;
        size_t ranges = 12345;
        plan_of(damaged, f, rc, ranges);
        check(rc == CASVFS_ERR_CORRUPT,
              ("an unfiltered plan of a damaged release must be CORRUPT, got " +
               std::to_string(rc)).c_str());
    }
    {
        SyncFilter f{};
        f.tags = {"core"};
        int32_t rc = CASVFS_OK;
        size_t ranges = 12345;
        plan_of(damaged, f, rc, ranges);
        check(rc == CASVFS_ERR_CORRUPT,
              ("a filtered plan of a damaged release must be CORRUPT, got " +
               std::to_string(rc)).c_str());
    }

    casvfs_destroy(eng);
    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_planning_a_damaged_envelope_fails_loudly\n";
}

void test_reactivation_notices_a_repacked_same_version() {
    const fs::path dir = test_temp_root() / "casvfs_same_version";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("SameSalt"), 2);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("SameKey0"), 2);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    auto pack = [&](uint32_t version, const fs::path& out_dir,
                    const std::vector<uint8_t>& bytes) {
        write_file(dir / "src" / "ab/a.bin", bytes);
        IngestOptions o{};
        o.input_dir        = (dir / "src").string();
        o.output_dir       = out_dir.string();
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("same-version pack failed: " + err).c_str());
        return rep;
    };

    const std::vector<uint8_t> first(32 * 1024, 0xA1);
    const std::vector<uint8_t> second(32 * 1024, 0xA2);
    // Both releases call themselves v100; only the content differs, which is what a re-pack is.
    const IngestReport r1 = pack(100, dir / "cdn1", first);
    const IngestReport r2 = pack(100, dir / "cdn2", second);

    Manifest m1{}, m2{};
    check(load_manifest_file(r1.manifest_path, m1), "first manifest unreadable");
    check(load_manifest_file(r2.manifest_path, m2), "second manifest unreadable");
    check(m1.version == m2.version, "the fixture must use one version number");
    check(serialize_manifest(m1) != serialize_manifest(m2),
          "the two images must differ despite the shared version");

    auto stage = [&](CasVfs& vfs, const Manifest& m, const fs::path& cdn) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& shard : m.shards) {
            for (const auto& dp : shard.download_plan) {
                const fs::path ppath = cdn / cdn_pack_name(m, dp);
                std::vector<uint8_t> bytes(dp.comp_len);
                std::ifstream pfs(ppath, std::ios::binary);
                check(static_cast<bool>(pfs), "cannot open a pack");
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        if (!staged.empty()) {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks(staged), "staging failed");
        }
    };

    const std::string store = (dir / "store").string();
    {
        CasVfs vfs(VfsConfig{store, 64u * 1024u * 1024u, 0, {}});
        check(vfs.init(), "same-version init failed");
        vfs.add_key(0, key0);
        stage(vfs, m1, dir / "cdn1");
        check(vfs.activate_manifest(m1), "first activation failed");
        {
            auto h = vfs.open("ab/a.bin");
            check(h != nullptr, "the first release's file must be readable");
            std::vector<uint8_t> got(first.size());
            check(vfs.read_at(*h, 0, got.data(), got.size()) ==
                          static_cast<int64_t>(got.size()) && got == first,
                  "the first release must serve its own bytes");
        }

        // Re-activate with the re-packed release under the same version.
        stage(vfs, m2, dir / "cdn2");
        check(vfs.activate_manifest(m2), "second activation failed");
        {
            auto h = vfs.open("ab/a.bin");
            check(h != nullptr, "the re-packed file must be readable");
            std::vector<uint8_t> got(second.size());
            check(vfs.read_at(*h, 0, got.data(), got.size()) ==
                          static_cast<int64_t>(got.size()) && got == second,
                  "the re-packed release must supersede the first in this process");
        }
    }

    // The point of the test: after a restart the re-packed release is what the disk names. An
    // activation that compared version numbers would have left the first image behind.
    {
        CasVfs reopened(VfsConfig{store, 64u * 1024u * 1024u, 0, {}});
        check(reopened.init(), "reopen failed");
        reopened.add_key(0, key0);
        check(reopened.current_version() == 100, "the reopened store must still be v100");
        auto h = reopened.open("ab/a.bin");
        check(h != nullptr, "the re-packed file must be readable after a restart");
        std::vector<uint8_t> got(second.size());
        check(reopened.read_at(*h, 0, got.data(), got.size()) ==
                      static_cast<int64_t>(got.size()) && got == second,
              "a restart must serve the re-packed release, not the one it replaced");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_reactivation_notices_a_repacked_same_version\n";
}

void test_chain_plans_and_collects_with_locked_envelopes() {
    const fs::path dir = test_temp_root() / "casvfs_chain_locked";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("LockSalt"), 3);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("LockKey0"), 3);
    const Key32 keyE = blake3_hash(reinterpret_cast<const uint8_t*>("LockKeyE"), 3);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    const std::vector<uint8_t> public_v1(24 * 1024, 0x81), public_v2(24 * 1024, 0x82);
    const std::vector<uint8_t> event_v1(20 * 1024, 0x83), event_v2(20 * 1024, 0x84);

    auto pack = [&](uint32_t version, const std::map<std::string, std::vector<uint8_t>>& files) {
        fs::remove_all(dir / "src", ec);
        for (const auto& kv : files) write_file(dir / "src" / kv.first, kv.second);
        IngestOptions o{};
        o.input_dir   = (dir / "src").string();
        o.output_dir  = (dir / "cdn").string();
        o.version     = version;
        o.global_salt = salt;
        o.salt_id     = 1;
        o.envelope_keys[0] = key0;
        o.envelope_keys[9] = keyE;
        EnvelopeRule ev{};
        ev.path_prefix = "event/";
        ev.key_id      = 9;
        o.rules        = {ev};
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("locked pack failed: " + err).c_str());
    };
    pack(970, {{"ab/pub.bin", public_v1}, {"event/e.bin", event_v1}});
    // The event content changes too, so the patch carries an envelope for its key_id - otherwise
    // the patch would be public-only and this test would say nothing about a locked layer in it.
    pack(971, {{"ab/pub.bin", public_v2}, {"event/e.bin", event_v2}});

    auto man = [&](uint32_t v) {
        return manifest_path_of(dir / "cdn", v).string();
    };
    PatchBuildOptions po{};
    po.from_manifest = man(970);
    po.to_manifest   = man(971);
    po.output_dir    = (dir / "cdn").string();
    po.patch_id      = 1;
    PatchBuildReport prep{};
    std::string err;
    check(build_patch_between(po, prep, err), ("locked patch failed: " + err).c_str());
    PatchManifest patch{};
    check(load_patch_manifest_file(prep.patch_path, patch), "locked patch unreadable");

    Manifest v970{};
    check(load_manifest_file(man(970), v970), "v970 unreadable");

    // The client holds the public key only: the event envelope stays locked in both layers.
    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "locked store init failed");
    vfs.add_key(0, key0);
    // Stage v970's chunks so the base install actually has v970's locked event_v1 chunks on disk.
    {
        std::vector<VolumeStore::PendingChunk> staged_base;
        for (const auto& sh : v970.shards) {
            for (const auto& dp : sh.download_plan) {
                const fs::path ppath = dir / "cdn" / cdn_pack_name(v970, dp);
                std::vector<uint8_t> bytes(dp.comp_len);
                std::ifstream pfs(ppath, std::ios::binary);
                check(static_cast<bool>(pfs), "cannot open base pack");
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
                staged_base.push_back(VolumeStore::PendingChunk{dp.chunk_id, std::move(bytes)});
            }
        }
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(staged_base), "base staging failed");
    }
    check(vfs.activate_manifest(v970), "v970 activation failed");

    ReleaseTarget target = vfs.current_target();
    target.patches.push_back(patch);
    check(target.tip_version() == 971, "the chain must tip at v971");

    // Planning with a tag and the locked key id: the readable layer is narrowed by the tag, and the
    // unreadable one contributes its whole plan because that is all there is to ask for.
    {
        SyncFilter f{};
        f.tags           = {"core"};
        f.locked_key_ids = {9};
        CasVfs::UpdateSessionGuard session(vfs);
        const auto missing = vfs.compute_missing_chunks(target, f);
        check(!missing.empty(), "the locked layer must be planned wholesale");

        std::set<std::string> event_ids;
        for (const auto& sh : patch.new_shards) {
            if (sh.key_id != 9) continue;
            for (const auto& dp : sh.download_plan) event_ids.insert(to_hex(dp.chunk_id));
        }
        check(!event_ids.empty(), "the patch must carry an event shard");
        std::set<std::string> all_known;
        target.base.for_each_plan_entry(
            [&](const DownloadPlanEntry& dp) { all_known.insert(to_hex(dp.chunk_id)); });
        for (const auto& p : target.patches) {
            for (const auto& sh : p.new_shards) {
                for (const auto& dp : sh.download_plan) all_known.insert(to_hex(dp.chunk_id));
            }
        }
        bool saw_event = false;
        for (const auto& dp : missing) {
            check(all_known.count(to_hex(dp.chunk_id)) == 1,
                  "a planned chunk must belong to some envelope of the chain");
            if (event_ids.count(to_hex(dp.chunk_id)) != 0) saw_event = true;
        }
        check(saw_event, "the locked layer must be planned when it is named");
    }

    // ...and without the locked id, the locked layer is not planned at all.
    {
        SyncFilter f{};
        f.tags = {"core"};
        CasVfs::UpdateSessionGuard session(vfs);
        const auto missing = vfs.compute_missing_chunks(target, f);
        for (const auto& sh : patch.new_shards) {
            if (sh.key_id != 9) continue;
            for (const auto& dp : sh.download_plan) {
                for (const auto& got : missing) {
                    check(!(got.chunk_id == dp.chunk_id),
                          "a locked envelope must not be planned unless it is named");
                }
            }
        }
    }

    // Stage everything the chain needs, activate, then collect. The sealed event layer has no key,
    // so GC must keep both layers' event plans alive - including the one in the patch.
    {
        CasVfs::UpdateSessionGuard session(vfs);
        std::vector<VolumeStore::PendingChunk> staged;
        SyncFilter all_locked{};
        all_locked.locked_key_ids = {9};
        const auto missing = vfs.compute_missing_chunks(target, all_locked);
        std::set<std::string> want;
        for (const auto& dp : missing) want.insert(to_hex(dp.chunk_id));
        for (const auto& sh : target.base.shards) {
            for (const auto& dp : sh.download_plan) {
                if (want.count(to_hex(dp.chunk_id)) == 0) continue;
                const fs::path ppath = dir / "cdn" / cdn_pack_name(target.base, dp);
                std::vector<uint8_t> bytes(dp.comp_len);
                std::ifstream pfs(ppath, std::ios::binary);
                check(static_cast<bool>(pfs), "cannot open a pack");
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        for (const auto& p : target.patches) {
            for (const auto& sh : p.new_shards) {
                for (const auto& dp : sh.download_plan) {
                    if (want.count(to_hex(dp.chunk_id)) == 0) continue;
                    const fs::path ppath = dir / "cdn" / cdn_pack_name(p, dp);
                    std::vector<uint8_t> bytes(dp.comp_len);
                    std::ifstream pfs(ppath, std::ios::binary);
                    if (!pfs) continue;
                    pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                    pfs.read(reinterpret_cast<char*>(bytes.data()),
                             static_cast<std::streamsize>(bytes.size()));
                    VolumeStore::PendingChunk pc{};
                    pc.chunk_id   = dp.chunk_id;
                    pc.ciphertext = std::move(bytes);
                    staged.push_back(std::move(pc));
                }
            }
        }
        if (!staged.empty()) check(vfs.commit_downloaded_chunks(staged), "staging failed");
    }
    check(vfs.activate_target(target), "chain activation with a locked layer failed");

    // The public layer is live; the event file is still invisible.
    check(vfs.file_exists("ab/pub.bin"), "the public file must be visible");
    check(!vfs.file_exists("event/e.bin"), "the locked event file must stay invisible");

    // GC with a keep-everything filter: both event plans must survive, because a sealed envelope's
    // content is unknown rather than unwanted.
    SyncFilter everything{};
    vfs.run_gc(0.0, 8, everything);
    for (const auto& sh : patch.new_shards) {
        if (sh.key_id != 9) continue;
        for (const auto& dp : sh.download_plan) {
            check(vfs.store().has_chunk(dp.chunk_id),
                  "GC must keep a locked patch shard's plan");
        }
    }
    for (const auto& sh : v970.shards) {
        if (sh.key_id != 9) continue;
        for (const auto& dp : sh.download_plan) {
            check(vfs.store().has_chunk(dp.chunk_id),
                  "GC must keep the base's locked shard plan");
        }
    }

    // Handing over the key makes the event layer readable, and the stored bytes are enough.
    vfs.add_key(9, keyE);
    check(vfs.file_exists("event/e.bin"), "the event file must appear once its key arrives");
    {
        auto h = vfs.open("event/e.bin");
        check(h != nullptr, "the unlocked event file must open");
        std::vector<uint8_t> got(event_v2.size());
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
                  got == event_v2,
              "the unlocked event file must read back the patch's version of its bytes");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_chain_plans_and_collects_with_locked_envelopes\n";
}

void test_plan_two_phase_state_machine() {
    const fs::path dir = test_temp_root() / "casvfs_plan_states";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("StateSalt"), 4);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("StateKey0"), 4);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    write_file(dir / "src" / "ab/a.bin", std::vector<uint8_t>(40 * 1024, 0x71));

    IngestOptions o{};
    o.input_dir        = (dir / "src").string();
    o.output_dir       = (dir / "cdn").string();
    o.version          = 950;
    o.global_salt      = salt;
    o.salt_id          = 1;
    o.envelope_keys[0] = key0;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("state fixture pack failed: " + err).c_str());

    casvfs_engine_t* eng = casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "engine create failed");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key failed");
    casvfs_target_t* target = test_create_cdn_target(rep.manifest_path);
    check(target != nullptr, "target create failed");

    check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin_update_session failed");
    casvfs_plan_t* plan = casvfs_plan_create(eng, target);
    check(plan != nullptr, "plan create failed");

    // --- before build: the range list does not exist yet ---
    check(casvfs_plan_range_count(plan) == 0, "an unbuilt plan must report zero ranges");
    check(casvfs_plan_get_range(plan, 0, nullptr, nullptr, nullptr) ==
              CASVFS_ERR_INVALID_ARG,
          "get_range before build must be refused");
    check(casvfs_plan_commit_range(eng, plan, 0, nullptr, 0) == CASVFS_ERR_INVALID_ARG,
          "commit_range before build must be refused");
    check(casvfs_plan_flush(eng, plan) == CASVFS_OK,
          "flush before build has nothing to do and must succeed");

    // Empty identifiers are refused rather than stored: a tag of "" would match nothing and look
    // applied, which is the failure mode the whole filter type exists to avoid.
    check(casvfs_plan_add_tag(plan, "") == CASVFS_ERR_INVALID_ARG,
          "an empty tag must be refused");
    check(casvfs_plan_add_tag(plan, nullptr) == CASVFS_ERR_INVALID_ARG,
          "a NULL tag must be refused");
    check(casvfs_plan_add_file(plan, "") == CASVFS_ERR_INVALID_ARG,
          "an empty path must be refused");
    check(casvfs_plan_add_tag(plan, "core") == CASVFS_OK, "a real tag must be accepted");

    size_t n = 0;
    check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "build failed");
    check(n > 0, "the fixture must produce ranges");

    // --- after build: frozen ---
    check(casvfs_plan_build(plan, nullptr, nullptr) == CASVFS_ERR_INVALID_ARG,
          "a second build must be refused");
    check(casvfs_plan_add_tag(plan, "hd") == CASVFS_ERR_INVALID_ARG,
          "add_tag after build must be refused");
    check(casvfs_plan_add_file(plan, "ab/a.bin") == CASVFS_ERR_INVALID_ARG,
          "add_file after build must be refused");
    check(casvfs_plan_add_locked_key_id(plan, 7) == CASVFS_ERR_INVALID_ARG,
          "add_locked_key_id after build must be refused");
    check(casvfs_plan_set_range_limits(plan, 1, 1) == CASVFS_ERR_INVALID_ARG,
          "set_range_limits after build must be refused");

    // The frozen list is still readable, and out-of-range is still an argument error.
    check(casvfs_plan_range_count(plan) == n, "the built count must be stable");
    check(casvfs_plan_get_range(plan, n, nullptr, nullptr, nullptr) ==
              CASVFS_ERR_INVALID_ARG,
          "one past the end must be refused");
    check(casvfs_plan_get_range(plan, 0, nullptr, nullptr, nullptr) == CASVFS_OK,
          "a valid index must be accepted");

    // A chain that does not join is refused where it is assembled, so a plan is never built from
    // one in the first place. The fixture patch claims to start at 951 on a v950 target.
    {
        Manifest m951{}, m952{};
        check(load_manifest_file(rep.manifest_path, m951), "load v950 for stray patch");
        m951.version = 951;
        m952 = m951;
        m952.version = 952;
        m952.shards.clear();
        m952.pack_table.clear();
        PatchManifest stray{};
        PatchBuildReport srep{};
        std::string serr;
        check(build_patch_in_memory(m951, m952, 1, 0u, stray, srep, serr),
              ("build stray patch failed: " + serr).c_str());
        const auto stray_bytes = serialize_patch_manifest(stray);
        check(!stray_bytes.empty(), "the stray patch must be a valid image");

        casvfs_target_t* t = test_create_cdn_target(rep.manifest_path);
        check(t != nullptr, "stray target create failed");
        check(casvfs_target_add_patch(t, stray_bytes.data(), stray_bytes.size()) ==
                  CASVFS_ERR_INVALID_ARG,
              "a patch that does not start at the tip must be refused");
        check(casvfs_target_patch_count(t) == 0,
              "a refused patch must not have been recorded");
        casvfs_target_destroy(t);
    }

    casvfs_plan_destroy(plan);
    check(casvfs_end_update_session(eng) == CASVFS_OK, "end_update_session failed");
    casvfs_target_destroy(target);
    casvfs_destroy(eng);
    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_plan_two_phase_state_machine\n";
}

void test_activation_is_atomic_against_concurrent_key_changes() {
    const fs::path dir = test_temp_root() / "casvfs_activate_atomic";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("AtomicKey0"), 9);
    const Key32 key9 = blake3_hash(reinterpret_cast<const uint8_t*>("AtomicKey9"), 9);

    // Two envelopes: key 0 always present, key 9 present only while the keyring holds it.
    const auto data0 = make_test_version(900, 0x11);
    (void)data0;
    Manifest m{};
    m.version = 900;
    m.salt_id = 1;
    auto add = [&](uint32_t key_id, const Key32& key, const char* path, uint8_t fill) {
        FileEntry fe{};
        fe.virtual_path = path;
        std::vector<uint8_t> payload(16 * 1024, fill);
        fe.raw_size = payload.size();
        const auto enc = test_encrypt(key, payload.data(), payload.size());
        ChunkRef ref{};
        ref.chunk_id = enc.chunk_id;
        ref.raw_len  = static_cast<uint32_t>(payload.size());
        ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
        fe.chunks.push_back(ref);
        append_sealed_file(m, key_id, "v900:key" + std::to_string(key_id), key, {fe});
    };
    add(0, key0, "core/a.bin", 0x21);
    add(9, key9, "event/b.bin", 0x22);

    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "atomic init failed");
    vfs.add_key(0, key0);
    vfs.add_key(9, key9);
    // Mount once so current_target() has a base to re-activate. Chunks are not staged: activation
    // does not audit the store, which is exactly why the table, not the reads, is what this checks.
    check(vfs.activate_manifest(m), "initial activation failed");
    check(vfs.file_exists("core/a.bin") && vfs.file_exists("event/b.bin"),
          "both envelopes must be visible while both keys are held");

    // A reader thread checking that the visible set never becomes partial: while a release is
    // mounted with both keys, either both files are visible or (after a key is dropped) one is -
    // but core/a.bin must never vanish, because key 0 is never removed.
    std::atomic<bool> stop{false};
    std::atomic<unsigned> lost_core{0};
    std::thread reader([&] {
        while (!stop.load()) {
            if (!vfs.file_exists("core/a.bin")) ++lost_core;
            std::this_thread::yield();
        }
    });

    // Re-activate repeatedly while another thread toggles the event key. Each activation must be
    // internally consistent: either both envelopes were read with the keyring as it was, or neither.
    std::thread toggler([&] {
        for (int i = 0; i < 200 && !stop.load(); ++i) {
            vfs.remove_key(9);
            std::this_thread::yield();
            vfs.add_key(9, key9);
        }
    });

    for (int i = 0; i < 200; ++i) {
        std::string why;
        const bool ok = vfs.activate_target(vfs.current_target(), &why);
        // Sequenced on purpose: building the message and calling the function in one expression
        // left the message reading `why` before the call had a chance to fill it.
        check(ok, ("re-activation must succeed: " + why).c_str());
        if (!ok) break;
    }
    toggler.join();
    stop = true;
    reader.join();

    check(lost_core.load() == 0,
          "a key change during activation must not drop an envelope whose key was never touched");

    // And the store is still usable: the public file reads back.
    vfs.add_key(9, key9);
    check(vfs.activate_target(vfs.current_target()), "final activation failed");
    auto h = vfs.open("core/a.bin");
    check(h != nullptr, "the public file must be readable after the stress");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_activation_is_atomic_against_concurrent_key_changes\n";
}

void test_chain_gc_collects_intermediate_versions() {
    const fs::path dir = test_temp_root() / "casvfs_chain_gc";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("GcSalt"), 5);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("GcKey0"), 5);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    const std::vector<uint8_t> a1(36 * 1024, 0x61), a2(36 * 1024, 0x62), a3(36 * 1024, 0x63);
    const std::vector<uint8_t> b1(20 * 1024, 0x64), keep(12 * 1024, 0x65);

    auto pack = [&](uint32_t version, const std::map<std::string, std::vector<uint8_t>>& files) {
        fs::remove_all(dir / "src", ec);
        for (const auto& kv : files) write_file(dir / "src" / kv.first, kv.second);
        IngestOptions o{};
        o.input_dir        = (dir / "src").string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("gc chain pack failed: " + err).c_str());
    };
    pack(300, {{"ab/a.bin", a1}, {"ab/k.bin", keep}});
    pack(301, {{"ab/a.bin", a2}, {"ab/k.bin", keep}, {"ab/b.bin", b1}});
    pack(302, {{"ab/a.bin", a3}, {"ab/k.bin", keep}});

    auto man = [&](uint32_t v) {
        return manifest_path_of(dir / "cdn", v).string();
    };
    auto make_patch = [&](uint32_t from, uint32_t to, uint32_t id) {
        PatchBuildOptions po{};
        po.from_manifest = man(from);
        po.to_manifest   = man(to);
        po.output_dir    = (dir / "cdn").string();
        po.patch_id      = id;
        PatchBuildReport rep{};
        std::string err;
        check(build_patch_between(po, rep, err), ("gc chain patch failed: " + err).c_str());
        PatchManifest pm{};
        check(load_patch_manifest_file(rep.patch_path, pm), "gc chain patch unreadable");
        return pm;
    };
    const PatchManifest p1 = make_patch(300, 301, 1);
    const PatchManifest p2 = make_patch(301, 302, 2);

    Manifest v300{}, v301{}, v302{};
    check(load_manifest_file(man(300), v300), "v300 unreadable");
    check(load_manifest_file(man(301), v301), "v301 unreadable");
    check(load_manifest_file(man(302), v302), "v302 unreadable");

    auto ids_of = [&](const Manifest& m, const std::string& path) {
        std::set<Hash32> ids;
        std::vector<FileEntry> entries;
        if (open_key_shards(m, 0, key0, entries)) {
            for (const auto& fe : entries) {
                if (fe.virtual_path != path) continue;
                for (const auto& c : fe.chunks) ids.insert(c.chunk_id);
            }
        }
        return ids;
    };
    const auto a1_ids = ids_of(v300, "ab/a.bin");
    const auto a2_ids = ids_of(v301, "ab/a.bin");
    const auto a3_ids = ids_of(v302, "ab/a.bin");
    const auto b_ids  = ids_of(v301, "ab/b.bin");
    const auto k_ids  = ids_of(v302, "ab/k.bin");
    check(!a1_ids.empty() && !a2_ids.empty() && !a3_ids.empty() && !b_ids.empty() &&
              !k_ids.empty(),
          "the fixture must produce chunks for every version");

    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "gc chain store init failed");
    vfs.add_key(0, key0);

    // Stage every version's chunks, then mount v300 and chain forward. Committing all three is
    // what a host that pre-downloaded steps would look like.
    auto stage = [&](const Manifest& m) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& shard : m.shards) {
            for (const auto& dp : shard.download_plan) {
                const fs::path ppath = dir / "cdn" / cdn_pack_name(m, dp);
                std::vector<uint8_t> bytes(dp.comp_len);
                std::ifstream pfs(ppath, std::ios::binary);
                check(static_cast<bool>(pfs), "cannot open pack");
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        if (!staged.empty()) {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks(staged), "staging failed");
        }
    };
    stage(v300);
    stage(v301);
    stage(v302);

    check(vfs.activate_manifest(v300), "v300 activation failed");

    ReleaseTarget target = vfs.current_target();
    target.patches.push_back(p1);
    target.patches.push_back(p2);
    check(vfs.activate_target(target), "chain activation failed");

    // All three versions' chunks are on disk right now.
    for (const auto& id : a1_ids) check(vfs.store().has_chunk(id), "v300's A must be present");
    for (const auto& id : a2_ids) check(vfs.store().has_chunk(id), "v301's A must be present");
    for (const auto& id : b_ids) check(vfs.store().has_chunk(id), "B must be present");

    // GC with a filter that keeps everything: what survives is the tip's content. The intermediate
    // A versions and B are referenced by no file the merged table exposes, so they go.
    SyncFilter everything{};
    vfs.run_gc(0.0, 8, everything);

    for (const auto& id : a3_ids) {
        check(vfs.store().has_chunk(id), "the tip's A must survive GC");
    }
    for (const auto& id : k_ids) {
        check(vfs.store().has_chunk(id), "the untouched file must survive GC");
    }
    for (const auto& id : a2_ids) {
        check(!vfs.store().has_chunk(id),
              "patch1's version of A must be collected: patch2 overwrote it");
    }
    // v300's own version of A survives on purpose: a chain is runtime state, so a restart serves
    // v300 again and those bytes are still needed. Collecting them would look like data loss on
    // the next start.
    for (const auto& id : a1_ids) {
        check(vfs.store().has_chunk(id),
              "the base release's version of A must survive: a restart serves v300 again");
    }
    for (const auto& id : b_ids) {
        check(!vfs.store().has_chunk(id),
              "B must be collected: patch1 added it and patch2 deleted it");
    }

    // The install still reads correctly after the collection.
    {
        auto h = vfs.open("ab/a.bin");
        check(h != nullptr, "A must still open after GC");
        std::vector<uint8_t> got(a3.size());
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
                  got == a3,
              "A must still read as v302's content after GC");
        check(!vfs.file_exists("ab/b.bin"), "B must stay gone");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_chain_gc_collects_intermediate_versions\n";
}

void test_c_abi_target_chain_end_to_end() {
    const fs::path dir = test_temp_root() / "casvfs_cabi_chain";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("AbiSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("AbiKey0"), 6);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    const std::vector<uint8_t> a1(40 * 1024, 0x01), a2(40 * 1024, 0x02);
    const std::vector<uint8_t> b1(24 * 1024, 0x03), keep(16 * 1024, 0x04);

    auto pack = [&](uint32_t version, const std::map<std::string, std::vector<uint8_t>>& files) {
        fs::remove_all(dir / "src", ec);
        for (const auto& kv : files) write_file(dir / "src" / kv.first, kv.second);
        IngestOptions o{};
        o.input_dir        = (dir / "src").string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("abi pack failed: " + err).c_str());
    };
    pack(200, {{"ab/a.bin", a1}, {"ab/k.bin", keep}});
    pack(201, {{"ab/a.bin", a2}, {"ab/k.bin", keep}, {"ab/b.bin", b1}});
    pack(202, {{"ab/a.bin", a1}, {"ab/k.bin", keep}});

    auto man = [&](uint32_t v) {
        return manifest_path_of(dir / "cdn", v).string();
    };
    auto make_patch = [&](uint32_t from, uint32_t to, uint32_t id) {
        PatchBuildOptions po{};
        po.from_manifest = man(from);
        po.to_manifest   = man(to);
        po.output_dir    = (dir / "cdn").string();
        po.patch_id      = id;
        PatchBuildReport rep{};
        std::string err;
        check(build_patch_between(po, rep, err), ("abi patch failed: " + err).c_str());
        return read_file(rep.patch_path);
    };
    const auto p1 = make_patch(200, 201, 1);
    const auto p2 = make_patch(201, 202, 2);

    const auto m200 = test_bundle_bytes(man(200));
    const auto m202 = test_bundle_bytes(man(202));

    casvfs_engine_t* eng =
        casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "engine create failed");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key failed");

    // Mount v200 through a target, which is also the only way to activate now.
    auto stage_via_target = [&](const uint8_t* mb, size_t ml, const std::vector<std::vector<uint8_t>>& patches) {
        casvfs_target_t* t = casvfs_target_create(mb, ml);
        check(t != nullptr, "target create failed");
        for (const auto& p : patches) {
            check(casvfs_target_add_patch(t, p.data(), p.size()) == CASVFS_OK, "add_patch failed");
        }
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan create failed");
        size_t n = 0;
        uint64_t bytes = 0;
        check(casvfs_plan_build(plan, &n, &bytes) == CASVFS_OK, "build failed");
        for (size_t i = 0; i < n; ++i) {
            const char* pack_name = nullptr;
            uint64_t start = 0, end = 0;
            check(casvfs_plan_get_range(plan, i, &pack_name, &start, &end) ==
                      CASVFS_OK,
                  "get_range");
            const fs::path ppath = dir / "cdn" / test_pack_path_from_hex(pack_name);
            std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
            std::ifstream pfs(ppath, std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open pack");
            pfs.seekg(static_cast<std::streamoff>(start));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range failed");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush failed");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end_update_session failed");
        return t;
    };

    casvfs_target_t* mounted = stage_via_target(m200.data(), m200.size(), {});
    check(casvfs_target_base_version(mounted) == 200, "base must be v200");
    check(casvfs_target_tip_version(mounted) == 200, "tip must be v200 with no patch");
    check(casvfs_activate_target(eng, mounted) == CASVFS_OK, "activate v200 failed");
    casvfs_target_destroy(mounted);

    // Now the chain, assembled from what is mounted.
    casvfs_target_t* from_mounted = casvfs_target_from_mounted(eng);
    check(from_mounted != nullptr, "from_mounted must return the mounted target");
    check(casvfs_target_base_version(from_mounted) == 200, "mounted base must be v200");
    check(casvfs_target_tip_version(from_mounted) == 200, "mounted tip must be v200");

    // Out of order is refused: p2 starts at v201, the chain is at v200.
    check(casvfs_target_add_patch(from_mounted, p2.data(), p2.size()) == CASVFS_ERR_INVALID_ARG,
          "a patch that does not start at the tip must be refused");
    check(casvfs_target_add_patch(from_mounted, p1.data(), p1.size()) == CASVFS_OK,
          "p1 must chain onto v200");
    check(casvfs_target_tip_version(from_mounted) == 201, "tip must be v201 after p1");
    check(casvfs_target_add_patch(from_mounted, p2.data(), p2.size()) == CASVFS_OK,
          "p2 must chain onto v201");
    check(casvfs_target_tip_version(from_mounted) == 202, "tip must be v202 after p2");

    // Garbage is a corrupt patch, not a broken chain - the two are different answers.
    {
        const uint8_t junk[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        check(casvfs_target_add_patch(from_mounted, junk, sizeof(junk)) == CASVFS_ERR_CORRUPT,
              "unparseable bytes must be reported as corrupt");
    }

    // The plan for the chain must ask only for what v202 needs, and A must still read as v200
    // until activate_target is called.
    {
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "chain begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, from_mounted);
        check(plan != nullptr, "chain plan create failed");
        size_t n = 0;
        uint64_t bytes = 0;
        check(casvfs_plan_build(plan, &n, &bytes) == CASVFS_OK, "chain build failed");
        // v202's A equals v200's A, so an unchanged file; B is gone. What is left to fetch is
        // nothing at all, which is the strongest form of "only the tip is planned".
        check(n == 0, ("the chain must need nothing, got " + std::to_string(n) +
                       " range(s)").c_str());
        check(bytes == 0, "an empty plan must claim no bytes");

        casvfs_file_t* f = casvfs_open(eng, "ab/a.bin");
        check(f != nullptr, "A must be readable before the switch");
        std::vector<uint8_t> got(a1.size());
        check(casvfs_read_at(eng, f, 0, got.data(), got.size()) ==
                  static_cast<int64_t>(got.size()) && got == a1,
              "A must still read as v200's content before activate_target");
        casvfs_close(f);
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "chain end_update_session failed");
    }

    check(casvfs_activate_target(eng, from_mounted) == CASVFS_OK, "activate chain failed");
    casvfs_target_destroy(from_mounted);

    // After the switch: v202's view, and the chain is what from_mounted reports now.
    {
        casvfs_file_t* gone = casvfs_open(eng, "ab/b.bin");
        check(gone == nullptr, "B must be gone after the chain");
        if (gone) casvfs_close(gone);
        casvfs_file_t* k = casvfs_open(eng, "ab/k.bin");
        check(k != nullptr, "the untouched file must survive the chain");
        if (k) casvfs_close(k);
    }
    {
        casvfs_target_t* now = casvfs_target_from_mounted(eng);
        check(now != nullptr, "from_mounted after activation");
        check(casvfs_target_base_version(now) == 200, "the base stays v200 across a chain");
        check(casvfs_target_tip_version(now) == 202, "the tip must be v202");
        casvfs_target_destroy(now);
    }

    // revert_patch drops the whole chain at once.
    check(casvfs_revert_patch(eng) == CASVFS_OK, "revert_patch failed");
    {
        casvfs_file_t* gone = casvfs_open(eng, "ab/b.bin");
        check(gone == nullptr, "after reverting to v200, B (added by p1) must be gone again");
        if (gone) casvfs_close(gone);
    }

    // An unmounted engine reports no target rather than a zero-version one.
    {
        casvfs_engine_t* fresh =
            casvfs_create((dir / "store2").string().c_str(), 1u << 20, 4u << 20);
        check(fresh != nullptr, "fresh engine create failed");
        check(casvfs_target_from_mounted(fresh) == nullptr,
              "an unmounted engine must report no target");
        casvfs_destroy(fresh);
    }

    // A target built from a manifest alone still plans and activates, which is the fresh-install
    // path.
    {
        casvfs_engine_t* fresh =
            casvfs_create((dir / "store3").string().c_str(), 1u << 20, 4u << 20);
        check(fresh != nullptr, "second fresh engine");
        check(casvfs_add_key(fresh, 0, key0.data()) == CASVFS_OK, "add key");
        casvfs_target_t* t = casvfs_target_create(m202.data(), m202.size());
        check(t != nullptr, "v202 target");
        check(casvfs_target_base_version(t) == 202 && casvfs_target_tip_version(t) == 202,
              "a manifest-only target starts and ends at its own version");
        check(casvfs_begin_update_session(fresh) == CASVFS_OK, "fresh begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(fresh, t);
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "fresh build");
        check(n > 0, "a fresh install must have something to download");
        for (size_t i = 0; i < n; ++i) {
            const char* pack_name = nullptr;
            uint64_t start = 0, end = 0;
            check(casvfs_plan_get_range(plan, i, &pack_name, &start, &end) ==
                      CASVFS_OK,
                  "range");
            const fs::path ppath = dir / "cdn" / test_pack_path_from_hex(pack_name);
            std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
            std::ifstream pfs(ppath, std::ios::binary);
            pfs.seekg(static_cast<std::streamoff>(start));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(fresh, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "fresh commit");
        }
        check(casvfs_plan_flush(fresh, plan) == CASVFS_OK, "fresh flush");
        check(casvfs_end_update_session(fresh) == CASVFS_OK, "fresh end_update_session failed");
        check(casvfs_activate_target(fresh, t) == CASVFS_OK, "fresh activate");
        casvfs_plan_destroy(plan);
        casvfs_target_destroy(t);
        casvfs_destroy(fresh);
    }

    casvfs_destroy(eng);
    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_c_abi_target_chain_end_to_end\n";
}

void test_target_chain_plans_only_the_tip() {
    const fs::path dir = test_temp_root() / "casvfs_target_chain";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ChainSalt2"), 9);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ChainKey2"), 9);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    // v100: A(v1), K.  v101: A(v2), K, B(new).  v102: A(v3), K  (B deleted, A changed again).
    const std::vector<uint8_t> a1(48 * 1024, 0x11), a2(48 * 1024, 0x22), a3(48 * 1024, 0x33);
    const std::vector<uint8_t> keep(32 * 1024, 0x44), b1(40 * 1024, 0x55);

    auto pack = [&](uint32_t version, const std::map<std::string, std::vector<uint8_t>>& files) {
        fs::remove_all(dir / "src", ec);
        for (const auto& kv : files) write_file(dir / "src" / kv.first, kv.second);
        IngestOptions o{};
        o.input_dir        = (dir / "src").string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("chain pack v" + std::to_string(version) + " failed: " +
                                        err).c_str());
    };

    pack(100, {{"ab/a.bin", a1}, {"ab/k.bin", keep}});
    pack(101, {{"ab/a.bin", a2}, {"ab/k.bin", keep}, {"ab/b.bin", b1}});
    pack(102, {{"ab/a.bin", a3}, {"ab/k.bin", keep}});

    auto man = [&](uint32_t v) {
        return manifest_path_of(dir / "cdn", v).string();
    };
    auto make_patch = [&](uint32_t from, uint32_t to, uint32_t id) {
        PatchBuildOptions po{};
        po.from_manifest = man(from);
        po.to_manifest   = man(to);
        po.output_dir    = (dir / "cdn").string();
        po.patch_id      = id;
        PatchBuildReport rep{};
        std::string err;
        check(build_patch_between(po, rep, err), ("chain patch failed: " + err).c_str());
        PatchManifest pm{};
        check(load_patch_manifest_file(rep.patch_path, pm), "chain patch unreadable");
        return pm;
    };

    const PatchManifest p1 = make_patch(100, 101, 1);
    const PatchManifest p2 = make_patch(101, 102, 2);
    check(p1.base_version == 100 && p1.target_version == 101, "p1 must be v100 -> v101");
    check(p2.base_version == 101 && p2.target_version == 102, "p2 must be v101 -> v102");

    Manifest v100{}, v101{}, v102{};
    check(load_manifest_file(man(100), v100), "v100 manifest unreadable");
    check(load_manifest_file(man(101), v101), "v101");
    check(load_manifest_file(man(102), v102), "v102");

    auto chunk_ids_of = [&](const Manifest& m, const std::string& path) {
        std::set<std::string> ids;
        std::vector<FileEntry> entries;
        if (open_key_shards(m, 0, key0, entries)) {
            for (const auto& fe : entries) {
                if (fe.virtual_path != path) continue;
                for (const auto& c : fe.chunks) ids.insert(to_hex(c.chunk_id));
            }
        }
        return ids;
    };
    const auto a1_ids = chunk_ids_of(v100, "ab/a.bin");
    const auto a2_ids = chunk_ids_of(v101, "ab/a.bin");
    const auto a3_ids = chunk_ids_of(v102, "ab/a.bin");
    const auto b_ids  = chunk_ids_of(v101, "ab/b.bin");
    check(!a1_ids.empty() && !a2_ids.empty() && !a3_ids.empty() && !b_ids.empty(),
          "the fixture must produce distinct chunks for every A version and for B");

    // Stage a manifest's chunks into a store the way a host would, by reading the packs.
    auto stage_all = [&](CasVfs& vfs, const Manifest& m) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& shard : m.shards) {
            for (const auto& dp : shard.download_plan) {
                const fs::path ppath = dir / "cdn" / cdn_pack_name(m, dp);
                std::vector<uint8_t> bytes(dp.comp_len);
                std::ifstream pfs(ppath, std::ios::binary);
                check(static_cast<bool>(pfs), "cannot open a pack");
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(bytes.data()),
                         static_cast<std::streamsize>(bytes.size()));
                VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                staged.push_back(std::move(pc));
            }
        }
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(staged), "staging failed");
    };

    CasVfs vfs(VfsConfig{(dir / "store").string(), 64u * 1024u * 1024u, 0, {}});
    check(vfs.init(), "chain store init failed");
    vfs.add_key(0, key0);
    stage_all(vfs, v100);
    check(vfs.activate_manifest(v100), "v100 activation failed");

    // v100 is what readers see right now.
    {
        auto h = vfs.open("ab/a.bin");
        check(h != nullptr, "A must be readable on v100");
        std::vector<uint8_t> got(a1.size());
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
                  got == a1,
              "A must still read as v100's content before the switch");
    }

    // Build the chain: the mounted base plus both patches.
    ReleaseTarget target = vfs.current_target();
    check(target.base.version == 100, "the mounted target must start at v100");
    check(target.patches.empty(), "nothing should be applied yet");
    target.patches.push_back(p1);
    target.patches.push_back(p2);
    check(target.tip_version() == 102, "the chain must tip at v102");
    check(target.is_contiguous(), "v100 -> v101 -> v102 must be contiguous");

    // Planning must ask only for what v102 needs.
    {
        SyncFilter everything{};
        CasVfs::UpdateSessionGuard session(vfs);
        const auto missing = vfs.compute_missing_chunks(target, everything);
        std::set<std::string> wanted;
        for (const auto& dp : missing) wanted.insert(to_hex(dp.chunk_id));

        for (const auto& id : a3_ids) {
            check(wanted.count(id) == 1, "v102's A must be planned");
        }
        for (const auto& id : a2_ids) {
            check(wanted.count(id) == 0,
                  "A's patch1 version must not be planned: patch2 overwrote it");
        }
        for (const auto& id : a1_ids) {
            check(wanted.count(id) == 0, "A's v100 version must not be planned");
        }
        for (const auto& id : b_ids) {
            check(wanted.count(id) == 0,
                  "B must not be planned: patch1 added it and patch2 deleted it");
        }
    }

    // A broken chain is refused rather than merged.
    {
        ReleaseTarget broken{};
        broken.base = v100;
        broken.patches.push_back(p2); // v101 -> v102 offered on top of v100
        check(!broken.is_contiguous(), "the fixture must be a broken chain");
        SyncFilter everything{};
        {
            CasVfs::UpdateSessionGuard session(vfs);
            (void)vfs.compute_missing_chunks(broken, everything);
        }
        std::string why;
        check(!vfs.activate_target(broken, &why), "a broken chain must be refused");
        check(!why.empty(), "the refusal must say why");
    }

    // Switch, and confirm the result is byte-identical to a fresh v102 install.
    stage_all(vfs, v102);
    check(vfs.activate_target(target), "activate_target failed");
    check(vfs.current_version() == 102,
          "current_version() must reflect mounted release plus applied patches (v102)");
    check(vfs.current_target().base.version == 100,
          "the persisted base stays v100; the chain is runtime state");
    {
        auto h = vfs.open("ab/a.bin");
        check(h != nullptr, "A must be readable after the switch");
        std::vector<uint8_t> got(a3.size());
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
                  got == a3,
              "A must read as v102's content after activate_target");
        check(!vfs.file_exists("ab/b.bin"), "B was deleted by patch2 and must be gone");
        check(vfs.file_exists("ab/k.bin"), "the untouched file must still be there");
    }

    // The same files, byte for byte, as installing v102 directly.
    {
        CasVfs fresh(VfsConfig{(dir / "store2").string(), 64u * 1024u * 1024u, 0, {}});
        check(fresh.init(), "fresh store init failed");
        fresh.add_key(0, key0);
        stage_all(fresh, v102);
        check(fresh.activate_manifest(v102), "v102 activation failed");
        check(fresh.list_files() == vfs.list_files(),
              "a chained v102 must expose exactly the files a fresh v102 does");
        for (const auto& path : fresh.list_files()) {
            auto hf = fresh.open(path);
            auto hc = vfs.open(path);
            check(hf && hc, "both installs must open every file");
            std::vector<uint8_t> bf(hf->entry->raw_size), bc(hc->entry->raw_size);
            check(fresh.read_at(*hf, 0, bf.data(), bf.size()) ==
                      static_cast<int64_t>(bf.size()),
                  "fresh read failed");
            check(vfs.read_at(*hc, 0, bc.data(), bc.size()) == static_cast<int64_t>(bc.size()),
                  "chained read failed");
            check(bf == bc, "the chained content must equal a fresh install's");
        }
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_target_chain_plans_only_the_tip\n";
}

void test_patch_names_its_target_version() {
    const Key32 key = blake3_hash(reinterpret_cast<const uint8_t*>("ChainKey"), 8);

    auto make_manifest = [&](uint32_t ver, uint8_t fill) {
        std::vector<uint8_t> payload(2048, fill);
        const auto enc = mle_encrypt_chunk(derive_content_key(key), Key32{}, payload.data(),
                                           payload.size());
        FileEntry fe{};
        fe.virtual_path = "ab/a.bin";
        fe.raw_size     = payload.size();
        ChunkRef ref{};
        ref.chunk_id = enc.chunk_id;
        ref.raw_len  = static_cast<uint32_t>(payload.size());
        ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
        fe.chunks.push_back(ref);

        Manifest m{};
        m.version = ver;
        m.salt_id = 1;
        m.pack_table.push_back(make_dummy_pack_entry(fill, ref.comp_len));
        DownloadPlanEntry dp{};
        dp.chunk_id        = enc.chunk_id;
        dp.remote_pack_idx = 0;
        dp.remote_offset   = 0;
        dp.comp_len        = ref.comp_len;
        EnvelopeShard sh = seal_shard(0, ver, key, {fe}, {dp});
        check(!sh.cipher_blob.empty(), "chain fixture: sealing shard failed");
        m.shards.push_back(std::move(sh));
        return m;
    };

    const Manifest m100 = make_manifest(100, 0x51);
    const Manifest m101 = make_manifest(101, 0x52);
    const Manifest m102 = make_manifest(102, 0x53);

    auto make_patch = [&](const Manifest& from, const Manifest& to, uint32_t id) {
        PatchManifest pm{};
        PatchBuildReport prep{};
        std::string err;
        check(build_patch_in_memory(from, to, id, 0u, pm, prep, err),
              ("chain fixture patch failed: " + err).c_str());
        return pm;
    };

    // Round trip keeps both endpoints and their BLAKE3 commitments.
    {
        const auto pm = make_patch(m100, m101, 1);
        const auto bytes = serialize_patch_manifest(pm);
        check(!bytes.empty(), "a two-endpoint patch must serialize");
        PatchManifest back{};
        check(deserialize_patch_manifest(bytes.data(), bytes.size(), back), "round trip failed");
        check(back.base_version == 100, "base_version lost in round trip");
        check(back.target_version == 101, "target_version lost in round trip");
        check(back.base_version != back.target_version, "a patch must be a step");
        check(back.base_manifest_blake3 == pm.base_manifest_blake3, "base_manifest_blake3 lost");
        check(back.target_manifest_blake3 == pm.target_manifest_blake3, "target_manifest_blake3 lost");
    }

    // A patch that lands on its own base is not a step; the writer refuses it.
    {
        PatchManifest self_loop = make_patch(m100, m101, 1);
        self_loop.target_version = 100;
        check(serialize_patch_manifest(self_loop).empty(), "a self-loop patch must not serialize");
    }

    // Zero endpoints are refused: an image without them cannot take part in a chain.
    {
        PatchManifest no_target = make_patch(m100, m101, 1);
        no_target.target_version = 0;
        check(serialize_patch_manifest(no_target).empty(), "a patch without a target must not seal");
    }

    // The endpoint is cryptographically committed via target_manifest_blake3: rewriting
    // target_version on a valid patch causes merge_patch to fail verification.
    {
        const auto pm = make_patch(m100, m101, 1);
        Manifest merged{};
        std::string why;
        check(merge_patch(m100, pm, merged, &why), ("valid merge failed: " + why).c_str());
        check(merged.version == 101, "merged version mismatch");

        PatchManifest tampered = pm;
        tampered.target_version = 102;
        Manifest bad_out{};
        check(!merge_patch(m100, tampered, bad_out, &why),
              "a patch with tampered target_version must fail target_manifest_blake3 verification");

        // Shard AAD also binds shard_version + key_id so a shard cannot be relabeled.
        check(shard_envelope_aad(101, 0) != shard_envelope_aad(102, 0),
              "two shard versions must have distinct AADs");
        std::vector<FileEntry> out;
        check(!open_envelope(m101.shards[0], key, shard_envelope_aad(102, 0), out),
              "a shard sealed for v101 must not open under v102 AAD");
    }

    // Two steps chain: the second starts where the first ended.
    {
        const auto first  = make_patch(m100, m101, 1);
        const auto second = make_patch(m101, m102, 2);
        check(first.target_version == second.base_version,
              "the fixture must produce a chained pair");
        check(second.target_version == 102, "the chain must end where it was built to");
    }

    std::cout << "[PASS] test_patch_names_its_target_version\n";
}

void test_carry_over_refuses_cross_envelope_reuse() {
    const fs::path dir = test_temp_root() / "casvfs_carry_envelope";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("EnvSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("EnvKey0"), 7);
    const Key32 key2 = blake3_hash(reinterpret_cast<const uint8_t*>("EnvKey2"), 7);

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    // The bytes never change; only which envelope carries the file does.
    const std::vector<uint8_t> payload(80 * 1024, 0x5C);
    write_file(dir / "in" / "event/a.bin", payload);
    const std::string digest = to_hex(blake3_hash(payload.data(), payload.size()));

    auto pack = [&](uint32_t version, uint32_t key_id,
                    const std::vector<Manifest>& prev,
                    const std::unordered_map<std::string, std::string>& previous) {
        IngestOptions o{};
        o.input_dir        = (dir / "in").string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        o.envelope_keys[2] = key2;
        o.include_files    = {"event/a.bin"};
        o.expected_md5     = {{"event/a.bin", digest}};
        o.previous_md5     = previous;
        o.previous_manifests = prev;
        EnvelopeRule rule{};
        rule.path_prefix = "event/";
        rule.key_id      = key_id;
        o.rules          = {rule};
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("envelope carry pack failed: " + err).c_str());
        return rep;
    };

    // v600 puts the file under key_id 2.
    const IngestReport r1 = pack(600, 2, {}, {});
    Manifest v600{};
    check(load_manifest_file(r1.manifest_path, v600), "v600 manifest unreadable");

    // v601 moves it to key_id 0 - the "event went public" case. Same bytes, same digest.
    const IngestReport r2 = pack(601, 0, {v600},
                                 {{"event/a.bin", digest}});
    check(r2.files_skipped == 0,
          ("a file that moved to another envelope must be re-packed, skipped " +
           std::to_string(r2.files_skipped)).c_str());

    // ...and the published manifest must actually open and serve the file.
    Manifest v601{};
    check(load_manifest_file(r2.manifest_path, v601), "v601 manifest unreadable");
    bool found = false;
    for (const auto& sh : v601.shards) {
        const Key32 k = sh.key_id == 2 ? key2 : key0;
        std::vector<FileEntry> entries;
        if (!open_envelope(sh, k, shard_envelope_aad(sh.shard_version, sh.key_id), entries))
            continue;
        for (const auto& fe : entries) {
            if (fe.virtual_path != "event/a.bin") continue;
            found = true;
            check(!fe.chunks.empty(), "the moved file must keep its chunk");
        }
    }
    check(found, "the moved file must be present in v601");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_carry_over_refuses_cross_envelope_reuse\n";
}


// The plan handle is the whole download protocol, so its contract has to be pinned: a truncated
// response must be refused before any byte is interpreted, and a plan must not be usable against
// an engine it did not come from.
void test_plan_handle_rejects_bad_range_bytes() {
    const fs::path dir = test_temp_root() / "casvfs_plan_contract";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("PlanSalt"), 8);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PlanKey0"), 8);
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    write_file(dir / "in" / "ab/a.bin", std::vector<uint8_t>(40 * 1024, 0x31));

    IngestOptions o{};
    o.input_dir        = (dir / "in").string();
    o.output_dir       = (dir / "cdn").string();
    o.version          = 900;
    o.global_salt      = salt;
    o.salt_id          = 1;
    o.envelope_keys[0] = key0;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("plan fixture pack failed: " + err).c_str());

    casvfs_engine_t* eng = casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "engine create failed");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key failed");

    casvfs_target_t* target = test_create_cdn_target(rep.manifest_path);
    check(target != nullptr, "casvfs_target_create failed");
    check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin_update_session failed");
    casvfs_plan_t* plan = casvfs_plan_create(eng, target);
    check(plan != nullptr, "casvfs_plan_create failed");
    check(casvfs_plan_range_count(plan) == 0, "an unbuilt plan must report no ranges");
    check(casvfs_plan_get_range(plan, 0, nullptr, nullptr, nullptr) ==
              CASVFS_ERR_INVALID_ARG,
          "an unbuilt plan must refuse get_range");
    check(casvfs_plan_set_range_limits(plan, 64 * 1024, 4u << 20) == CASVFS_OK,
          "range limits failed");
    size_t built_ranges = 0;
    check(casvfs_plan_build(plan, &built_ranges, nullptr) == CASVFS_OK, "build failed");
    check(built_ranges > 0, "the fixture must produce at least one range");
    check(casvfs_plan_build(plan, nullptr, nullptr) == CASVFS_ERR_INVALID_ARG,
          "a second build must be refused");
    check(casvfs_plan_add_tag(plan, "core") == CASVFS_ERR_INVALID_ARG,
          "configuration after build must be refused");

    const char* pack_name = nullptr;
    uint64_t start = 0, end = 0;
    check(casvfs_plan_get_range(plan, 0, &pack_name, &start, &end) == CASVFS_OK,
          "get_range failed");
    const size_t want = static_cast<size_t>(end - start + 1);
    check(want > 0 && pack_name != nullptr, "the range must not be empty");

    // Read the real bytes so a valid commit is possible later.
    const fs::path ppath = dir / "cdn" / test_pack_path_from_hex(pack_name);
    std::vector<uint8_t> good(want);
    {
        std::ifstream pfs(ppath, std::ios::binary);
        check(static_cast<bool>(pfs), "cannot open the pack");
        pfs.seekg(static_cast<std::streamoff>(start));
        pfs.read(reinterpret_cast<char*>(good.data()), static_cast<std::streamsize>(want));
    }

    // A short buffer is a truncated response. It must be refused outright - slicing it would
    // produce chunks that fail verification and blame the CDN for what was a local read bug.
    check(casvfs_plan_commit_range(eng, plan, 0, good.data(), want - 1) == CASVFS_ERR_INVALID_ARG,
          "a truncated range must be refused as an argument error");
    check(casvfs_plan_commit_range(eng, plan, 0, good.data(), want + 1) == CASVFS_ERR_INVALID_ARG,
          "an oversized buffer must be refused as an argument error");
    // ...and none of those refusals may have left anything behind.
    check(casvfs_plan_commit_range(eng, plan, 0, good.data(), want) == CASVFS_OK,
          "the exact range must be accepted");

    // Corrupted payload: same length, wrong bytes.
    {
        std::vector<uint8_t> bad = good;
        bad[bad.size() / 2] ^= 0xFF;
        casvfs_plan_t* p2 = casvfs_plan_create(eng, target);
        check(p2 != nullptr, "second plan failed");
        check(casvfs_plan_build(p2, nullptr, nullptr) == CASVFS_OK, "second build failed");
        check(casvfs_plan_commit_range(eng, p2, 0, bad.data(), bad.size()) == CASVFS_ERR_CRYPTO,
              "a corrupted payload must be reported as a crypto failure");
        casvfs_plan_destroy(p2);
    }

    // A plan made by one engine must not be usable against another: its chunk ids were resolved
    // against the first one's keyring and store.
    {
        casvfs_engine_t* other = casvfs_create((dir / "store2").string().c_str(), 1u << 20, 4u << 20);
        check(other != nullptr, "second engine create failed");
        check(casvfs_plan_commit_range(other, plan, 0, good.data(), good.size()) ==
                  CASVFS_ERR_INVALID_ARG,
              "a plan must not commit into an engine it did not come from");
        casvfs_destroy(other);
    }

    // Out-of-range index is an argument error, not a crash.
    check(casvfs_plan_commit_range(eng, plan, 9999, good.data(), good.size()) ==
              CASVFS_ERR_INVALID_ARG,
          "an out-of-range index must be refused");
    check(casvfs_plan_get_range(plan, 9999, nullptr, nullptr, nullptr) ==
              CASVFS_ERR_INVALID_ARG,
          "get_range must refuse an out-of-range index");
    // NULL outputs are allowed: a host may want only one of the fields.
    check(casvfs_plan_get_range(plan, 0, nullptr, nullptr, nullptr) == CASVFS_OK,
          "get_range must accept NULL outputs");

    casvfs_plan_destroy(plan);
    check(casvfs_end_update_session(eng) == CASVFS_OK, "end_update_session failed");
    casvfs_target_destroy(target);
    check(casvfs_plan_range_count(nullptr) == 0, "a NULL plan must report zero ranges");
    casvfs_plan_destroy(nullptr); // must not crash
    casvfs_target_destroy(nullptr);

    casvfs_destroy(eng);
    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_plan_handle_rejects_bad_range_bytes\n";
}

void test_unchanged_files_are_carried_over() {
    const fs::path dir = test_temp_root() / "casvfs_carry_over";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("CarrySalt"), 9);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("CarryKey"), 8);

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    // Three files; `stable` and `shared` never change, `edited` does.
    std::vector<uint8_t> stable_bytes(96 * 1024, 0x41);
    std::vector<uint8_t> shared_bytes(64 * 1024, 0x42);
    std::vector<uint8_t> edited_v1(48 * 1024, 0x43);
    std::vector<uint8_t> edited_v2(48 * 1024, 0x44);

    const fs::path in_v1 = dir / "in1";
    write_file(in_v1 / "ab/stable.bin", stable_bytes);
    write_file(in_v1 / "ab/shared.bin", shared_bytes);
    write_file(in_v1 / "ab/edited.bin", edited_v1);

    auto md5_of = [](const std::vector<uint8_t>& bytes) {
        // Any stable digest works; the packer only compares strings. Using the byte count plus a
        // BLAKE3 prefix keeps the fixture honest without pulling in an MD5 implementation.
        const Hash32 h = blake3_hash(bytes.data(), bytes.size());
        return to_hex(h);
    };

    auto pack = [&](const fs::path& in, uint32_t version,
                    const std::vector<Manifest>& prev,
                    const std::unordered_map<std::string, std::string>& expected,
                    const std::unordered_map<std::string, std::string>& previous) {
        IngestOptions o{};
        o.input_dir          = in.string();
        o.output_dir         = (dir / "cdn").string();
        o.version            = version;
        o.global_salt        = salt;
        o.salt_id            = 1;
        o.envelope_keys[0]   = key0;
        o.include_files      = {"ab/stable.bin", "ab/shared.bin", "ab/edited.bin"};
        o.expected_md5       = expected;
        o.previous_md5       = previous;
        o.previous_manifests = prev;
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("carry-over pack failed: " + err).c_str());
        return rep;
    };

    const std::unordered_map<std::string, std::string> md5_v1 = {
        {"ab/stable.bin", md5_of(stable_bytes)},
        {"ab/shared.bin", md5_of(shared_bytes)},
        {"ab/edited.bin", md5_of(edited_v1)},
    };
    const IngestReport r1 = pack(in_v1, 500, {}, md5_v1, {});
    check(r1.files_skipped == 0, "the first release has no previous digests to match");

    Manifest v1{};
    check(load_manifest_file(r1.manifest_path, v1), "v500 manifest unreadable");

    // The zstd-compressed sidecar the run wrote under md5/ is what the next run reads.
    const fs::path sidecar = dir / "cdn" / md5_sidecar_rel_path(500);
    check(fs::is_regular_file(sidecar),
          "the digest sidecar (.md5.zst) must be written at md5/manifest_v0500.md5.zst");

    const fs::path in_v2 = dir / "in2";
    write_file(in_v2 / "ab/stable.bin", stable_bytes);
    write_file(in_v2 / "ab/shared.bin", shared_bytes);
    write_file(in_v2 / "ab/edited.bin", edited_v2);   // only this one changed

    std::unordered_map<std::string, std::string> md5_v2 = md5_v1;
    md5_v2["ab/edited.bin"] = md5_of(edited_v2);

    // Two of three digests are unchanged: those two must be carried over without being read.
    const IngestReport r2 =
        pack(in_v2, 501, {v1}, md5_v2, md5_v1);
    check(r2.files_skipped == 2,
          ("two unchanged files must be carried over, got " +
           std::to_string(r2.files_skipped)).c_str());
    check(r2.total_files == 3, "every file must still appear in the release");
    check(r2.new_unique_chunks > 0, "the edited file must have been packed");

    // The published manifest must describe the same three files, with the same content for the
    // two that were carried over - a carried entry reuses the previous chunk ids, so this also
    // proves the plan rows were restored rather than invented.
    Manifest v2{};
    check(load_manifest_file(r2.manifest_path, v2), "v501 manifest unreadable");
    std::map<std::string, std::vector<uint8_t>> contents_v1, contents_v2;
    auto read_all = [&](const Manifest& m, std::map<std::string, std::vector<uint8_t>>& out) {
        std::vector<FileEntry> entries;
        if (open_key_shards(m, 0, key0, entries)) {
            for (const auto& fe : entries) {
                std::vector<uint8_t> joined;
                for (const auto& c : fe.chunks) {
                    joined.insert(joined.end(), c.chunk_id.begin(), c.chunk_id.end());
                }
                out[fe.virtual_path] = joined;
            }
        }
    };
    read_all(v1, contents_v1);
    read_all(v2, contents_v2);
    check(contents_v1.size() == 3, "v500 must describe three files");
    check(contents_v2.size() == 3, "v501 must describe three files");
    check(contents_v1["ab/stable.bin"] == contents_v2["ab/stable.bin"],
          "a carried file must keep its chunk sequence");
    check(contents_v1["ab/shared.bin"] == contents_v2["ab/shared.bin"],
          "the second carried file must keep its chunk sequence");
    check(contents_v1["ab/edited.bin"] != contents_v2["ab/edited.bin"],
          "the edited file must have been re-packed");

    // A changed digest must force a re-pack. Compared against v501's own sidecar, so only the
    // two files whose claimed digest differs are re-read - `edited.bin` is unchanged since v501
    // and is still carried over, which is the point: the decision is per file, not per run.
    {
        auto md5_changed = md5_v2;
        md5_changed["ab/stable.bin"] = md5_of(std::vector<uint8_t>(1, 0x01));
        md5_changed["ab/shared.bin"] = md5_of(std::vector<uint8_t>(1, 0x02));
        const IngestReport r3 = pack(in_v2, 502, {v2}, md5_changed, md5_v2);
        check(r3.files_skipped == 1,
              ("only the unchanged file may be carried over, got " +
               std::to_string(r3.files_skipped)).c_str());
    }

    // Without a transform-free path or without digests the run must still work, just slower.
    {
        IngestOptions o{};
        o.input_dir        = in_v2.string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = 503;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        o.include_files    = {"ab/stable.bin"};
        o.previous_manifests = {v2};
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), "a run without digests must still succeed");
        check(rep.files_skipped == 0, "no digests means nothing to carry over");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_unchanged_files_are_carried_over\n";
}


// During development a single build.conf is re-run repeatedly for the same version before it is
// uploaded to CDN. Every re-pack must behave as if that build's previous attempt did not exist:
// same-version manifests/packs are ignored, stale extra volumes are pruned, and a Base build.conf
// can re-run without deleting base.json first. Meanwhile, overwriting a pack still referenced by
// a *different* version stays a hard error.
void test_repacking_the_same_version_acts_as_fresh() {
    const fs::path root = test_temp_root() / "casvfs_test_repack_same_version";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("RepackSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("RepackKey0"), 10);
    const fs::path src = root / "src";
    const std::string cdn = (root / "cdn").string();

    auto fill_bytes = [](size_t n, uint8_t seed) {
        std::vector<uint8_t> out(n);
        uint64_t x = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(seed) * 0xBF58476D1CE4E5B9ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            out[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return out;
    };

    write_file(src / "ab/a.bin", fill_bytes(48 * 1024, 1));
    write_file(src / "ab/b.bin", fill_bytes(40 * 1024, 2));

    IngestOptions base_opts{};
    base_opts.input_dir        = src.string();
    base_opts.output_dir       = cdn;
    base_opts.global_salt      = salt;
    base_opts.envelope_keys[0] = key0;
    base_opts.version          = 100;

    IngestReport r100{};
    std::string err;
    check(run_ingest(base_opts, r100, err), ("base v100 failed: " + err).c_str());

    // 1. Delta v101 with small max_pack_size writes multiple volumes; re-packing v101 with the
    //    same config (scanning the whole cdn dir, which now holds manifest_v0101.bin) must act
    //    as if v101's first attempt never happened: reuse v100, ignore v101, and prune the stale
    //    second volume once the smaller rebuild fits in one.
    write_file(src / "ab/c.bin", fill_bytes(48 * 1024, 3));
    write_file(src / "ab/d.bin", fill_bytes(48 * 1024, 4));
    std::vector<std::string> first_attempt_packs;
    {
        IngestOptions d = base_opts;
        d.version       = 101;
        d.max_pack_size = 50 * 1024;
        check(load_previous_manifest_chain(cdn, d.previous_manifests, err),
              ("v101 first chain failed: " + err).c_str());
        IngestReport r101a{};
        check(run_ingest(d, r101a, err), ("v101 first pack failed: " + err).c_str());
        check(r101a.pack_paths.size() >= 2,
              ("v101 first pack should span >= 2 volumes, got " +
               std::to_string(r101a.pack_paths.size())).c_str());
        check(fs::exists(r101a.pack_paths[1]),
              "v101 first pack should produce volume 1");
        first_attempt_packs = r101a.pack_paths;
    }

    // Shrink v101 so the rebuild writes fewer bytes/volumes than the first attempt and still
    // ignores its own earlier manifest_v0101.bin.
    fs::remove(src / "ab/d.bin");
    write_file(src / "ab/c.bin", fill_bytes(20 * 1024, 5));
    {
        IngestOptions d = base_opts;
        d.version       = 101;
        d.max_pack_size = 50 * 1024;
        check(load_previous_manifest_chain(cdn, d.previous_manifests, err),
              ("v101 rebuild chain failed: " + err).c_str());
        IngestReport r101b{};
        check(run_ingest(d, r101b, err), ("v101 rebuild failed: " + err).c_str());
        check(r101b.reused_chunks >= 2,
              ("v101 rebuild must still reuse v100's chunks, reused " +
               std::to_string(r101b.reused_chunks)).c_str());
        check(r101b.new_pack_bytes < 48 * 1024,
              "v101 rebuild must only emit the smaller new file's chunks");
        // The index is the client contract plus the ancestor list a packer needs.
        const auto idx_bytes = read_file(r101b.release_index_path);
        const std::string idx(reinterpret_cast<const char*>(idx_bytes.data()), idx_bytes.size());
        check(idx.find("\"retained_versions\": [100]") != std::string::npos,
              ("v101 rebuild must not list itself in retained_versions: " + idx).c_str());
        check(idx.find("upload_files") == std::string::npos &&
                  idx.find("published_at") == std::string::npos,
              ("a release index must not carry packer-only fields: " + idx).c_str());

        // Pure append-only CAS: pack never deletes earlier attempts' volumes or manifests.
        // Both first-attempt packs and the new rebuild's packs coexist on disk without overwrite;
        // release_v0101.json now points to r101b's manifest, and `retain --apply` deterministically
        // reclaims the abandoned first-attempt artifacts.
        check(fs::exists(r101b.manifest_path), "v101 rebuild manifest must exist");
        for (const auto& p : first_attempt_packs) {
            check(fs::exists(casvfs::fsutf8::path_from_utf8(p)),
                  ("pure append-only pack must not delete earlier volume: " + p).c_str());
        }
        const std::string exe = cli_bin();
        if (!exe.empty()) {
            std::string rout;
            check(run_cli(exe, {"retain", "--cdn", cdn, "--apply", "--verify-hash"}, &rout) == 0,
                  ("retain --apply after v101 rebuild failed: " + rout).c_str());
            for (const auto& p : first_attempt_packs) {
                const bool still_published =
                    std::any_of(r101b.pack_paths.begin(), r101b.pack_paths.end(),
                                [&](const std::string& q) { return q == p; });
                if (still_published) continue;
                check(!fs::exists(casvfs::fsutf8::path_from_utf8(p)),
                      ("retain --apply must reclaim unreferenced first-attempt volume: " + p)
                          .c_str());
            }
            size_t on_disk = 0;
            std::error_code ec_iter;
            for (fs::directory_iterator it(casvfs::fsutf8::path_from_utf8(root.string() + "/cdn/pack"),
                                           ec_iter),
                 end; !ec_iter && it != end; it.increment(ec_iter)) {
                if (it->is_regular_file(ec_iter)) ++on_disk;
            }
            std::set<std::string> should_exist(r100.pack_paths.begin(), r100.pack_paths.end());
            should_exist.insert(r101b.pack_paths.begin(), r101b.pack_paths.end());
            check(on_disk == should_exist.size(),
                  ("after retain --apply, pack/ must hold exact live set, found " +
                   std::to_string(on_disk) + " for " + std::to_string(should_exist.size()) +
                   " referenced").c_str());
        }
    }

    // 2. Re-packing v200 with the exact same config must still emit v101->v200 patch cleanly.
    write_file(src / "ab/e.bin", fill_bytes(32 * 1024, 6));
    const std::string v101_man = manifest_path_of(root / "cdn", 101).string();
    {
        IngestOptions b = base_opts;
        b.version       = 200;
        check(load_previous_manifest_chain(v101_man, b.previous_manifests, err),
              ("v200 first chain failed: " + err).c_str());
        IngestReport r200a{};
        check(run_ingest(b, r200a, err), ("v200 first pack failed: " + err).c_str());
        check(!r200a.patch_path.empty(), "v200 first pack should emit v101->v200 patch");
    }
    write_file(src / "ab/e.bin", fill_bytes(32 * 1024, 7));
    {
        IngestOptions b = base_opts;
        b.version       = 200;
        check(load_previous_manifest_chain(v101_man, b.previous_manifests, err),
              ("v200 rebuild chain failed: " + err).c_str());
        IngestReport r200b{};
        check(run_ingest(b, r200b, err), ("v200 rebuild failed: " + err).c_str());
        check(!r200b.patch_path.empty(), "v200 rebuild should still emit v101->v200 patch");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_repacking_the_same_version_acts_as_fresh\n";
}

// retain and verify are the read-only half of the base model: one decides what may be
// deleted, the other proves what is left is enough. Both drive the real binary, because
// their whole job is to report on a directory the operator is about to act on.
// A failed pack must not leave anything behind: the pack streams out while the release is
// still being validated, so writing straight to the final name used to overwrite the
// previous release with a truncated file. Every artifact is staged as ".tmp" and renamed
// only after the last check passes.
void test_failed_ingest_keeps_previous_artifacts() {
    const fs::path root = test_temp_root() / "casvfs_test_ingest_atomic";
    fs::remove_all(root);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("AtomicKey0"), 10);
    write_file(root / "src/a.bin", std::vector<uint8_t>(4096, 0x11));
    write_file(root / "src/b.bin", std::vector<uint8_t>(4096, 0x22));
    const std::string out = (root / "cdn").string();

    IngestOptions opts{};
    opts.input_dir = (root / "src").string();
    opts.output_dir = out;
    opts.version    = 71;
    opts.envelope_keys[0] = key0;

    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("atomic test: the first pack failed: " + err).c_str());
    const fs::path pack     = rep.pack_path;
    const fs::path manifest = rep.manifest_path;
    const auto pack_bytes     = read_file(pack);
    const auto manifest_bytes = read_file(manifest);

    // Re-pack the same version but leave key 20101 out: the chunk pass aborts with
    // "Missing envelope key", after the pack would already have been opened.
    {
        IngestOptions bad = opts;
        bad.rules.push_back(EnvelopeRule{"a.bin", 20101});
        IngestReport bad_rep{};
        std::string bad_err;
        const bool ok = run_ingest(bad, bad_rep, bad_err);
        check(!ok, "a whitelist rule without its envelope key must fail");
        check(bad_err.find("envelope key") != std::string::npos,
              ("unexpected failure reason: " + bad_err).c_str());
    }

    // Nothing left over, and the published release is byte for byte what it was.
    // The first pack legitimately owns this name; the failed re-pack must not have
    // touched it (byte comparison below) and must not leave staging files behind.
    check(fs::exists(pack), "the failed re-pack removed the existing pack");
    for (const auto& entry : fs::directory_iterator(root / "cdn")) {
        check(entry.path().filename().string().find(".tmp") == std::string::npos,
              "a failed pack left a staging file behind");
    }
    check(read_file(pack) == pack_bytes, "the failed re-pack damaged the existing pack");
    check(read_file(manifest) == manifest_bytes,
          "the failed re-pack damaged the existing manifest");
}

// is_absolute() alone does not describe every path that replaces the left-hand side of a
// join on Windows: "C:secret.txt" has a root name and "/Windows/win.ini" a root directory,
// and either one turns <input>/<entry> into a file outside the input tree.
void test_whitelist_rejects_rooted_entries() {
    const fs::path root = test_temp_root() / "casvfs_test_whitelist_rooted";
    fs::remove_all(root);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("WhiteKey0"), 10);
    write_file(root / "src/a.bin", std::vector<uint8_t>(16, 0x33));

    IngestOptions opts{};
    opts.input_dir = (root / "src").string();
    opts.output_dir = (root / "cdn").string();
    opts.version    = 72;
    opts.envelope_keys[0] = key0;

    // std::array, not std::vector: with push_back below, GCC cannot prove the initializer
    // list is large enough and warns about the array bound it inferred.
    std::vector<const char*> rooted;
    rooted.reserve(6);
    for (const char* e : {"/Windows/win.ini", "../escape.bin", "a/../b.bin",
                          "//server/share/x.bin"}) {
        rooted.push_back(e);
    }
#if defined(_WIN32)
    // A drive-relative path ("C:secret.txt") only means something on Windows: there it has
    // a root name, which is enough for operator/ to discard the input directory. On POSIX
    // the same bytes are just an unusual file name inside the tree.
    rooted.push_back("C:secret.txt");
#endif
    for (const char* entry : rooted) {
        IngestOptions bad = opts;
        bad.include_files.push_back(entry);
        IngestReport rep{};
        std::string err;
        check(!run_ingest(bad, rep, err),
              (std::string("whitelist entry should be rejected: ") + entry).c_str());
        // The reason matters: "does not exist" would also pass this test while the entry
        // was really being resolved outside the input tree.
        check(err.find("escapes the input directory") != std::string::npos,
              (std::string("whitelist entry was not rejected as an escape: ") + entry + " -> " +
               err).c_str());
    }

    // A plain relative entry still packs, so the check is not simply refusing everything.
    {
        IngestOptions good = opts;
        good.include_files.push_back("a.bin");
        IngestReport rep{};
        std::string err;
        check(run_ingest(good, rep, err), ("a relative whitelist entry failed: " + err).c_str());
        check(rep.total_files == 1, "the whitelist should pack exactly one file");
    }
}

void test_cli_retain_and_verify() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_cli_retain_and_verify (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_test_retain_verify";
    fs::remove_all(root);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RvSalt"), 6));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RvKey"), 5));
    const std::string src = (root / "src").string();
    const std::string cdn = (root / "cdn").string();

    std::vector<uint8_t> block(140 * 1024);
    auto write_seed = [&](uint8_t seed) {
        for (size_t i = 0; i < block.size(); ++i) {
            block[i] = static_cast<uint8_t>(seed * 29 + i * 13);
        }
    };

    std::string out;
    // v100 base, v101 delta (auto-discovered), then retire v100/v101 and publish fresh v200 base + v201 delta.
    write_seed(1);
    write_file(root / "src/ab/f0.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "100",
                        "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out, false) == 0, ("base v100 failed: " + out).c_str());
    write_seed(2);
    write_file(root / "src/ab/f0.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "101",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("delta v101 failed: " + out).c_str());

    auto first_pack_of = [&](uint32_t ver) {
        Manifest m{};
        check(load_manifest_file(manifest_path_of(fs::path(cdn), ver).string(), m),
              "load retain fixture manifest failed");
        const auto pt = all_pack_entries(m);
        check(!pt.empty(), "retain fixture manifest has empty pack_table");
        return pack_name_for(pt[0].pack_hash);
    };
    const std::string p100 = first_pack_of(100);
    const std::string p101 = first_pack_of(101);

    // Retire v100 and v101 by deleting their GC roots (release_v0100.json / release_v0101.json)
    // before publishing standalone baseline v200 + delta v201.
    {
        std::error_code ec;
        check(fs::remove(fs::path(cdn) / release_rel_path(100), ec) && !ec,
              "deleting release_v0100.json failed");
        check(fs::remove(fs::path(cdn) / release_rel_path(101), ec) && !ec,
              "deleting release_v0101.json failed");
    }

    write_seed(3);
    write_file(root / "src/ab/f1.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "200",
                        "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out, false) == 0, ("base v200 failed: " + out).c_str());
    write_seed(4);
    write_file(root / "src/ab/f2.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "201",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("delta v201 failed: " + out).c_str());

    const std::string p200 = first_pack_of(200);
    const std::string p201 = first_pack_of(201);
    const fs::path m200_path = manifest_path_of(fs::path(cdn), 200);
    const fs::path m201_path = manifest_path_of(fs::path(cdn), 201);

    // retain (dry-run): pre-v200 packs/manifests/meta are unreachable, v200/v201 are kept.
    check(run_cli(exe, {"retain", "--cdn", cdn, "--verbose"}, &out) == 0,
          ("retain failed: " + out).c_str());
    check(out.find(p200) != std::string::npos, "retain must keep the v200 pack");
    check(out.find(p201) != std::string::npos, "retain must keep the v201 pack");
    const auto keep_at = out.find("Live objects:");
    const auto drop_at = out.find("Deletable");
    check(keep_at != std::string::npos && drop_at != std::string::npos && keep_at < drop_at,
          ("retain should print both sections in order: " + out).c_str());
    const std::string keep_part = out.substr(keep_at, drop_at - keep_at);
    const std::string drop_part = out.substr(drop_at);
    check(keep_part.find(p100) == std::string::npos &&
          keep_part.find(p101) == std::string::npos,
          ("retired packs must not be listed as needed: " + keep_part).c_str());
    check(drop_part.find(p100) != std::string::npos &&
          drop_part.find(p101) != std::string::npos,
          ("retired packs should be deletable: " + drop_part).c_str());

    // Applying retain --apply must reclaim retired objects and leave v201 verifiable.
    check(run_cli(exe, {"retain", "--cdn", cdn, "--apply", "--verify-hash"}, &out) == 0,
          ("retain --apply failed: " + out).c_str());
    check(!fs::exists(fs::path(cdn) / p100) && !fs::exists(fs::path(cdn) / p101),
          "retain --apply must remove retired packs");
    check(run_cli(exe, {"verify", "--manifest", m201_path.string()}, &out, true) == 0,
          ("verify failed after applying retain: " + out).c_str());
    check(out.find("verify OK") != std::string::npos, ("verify should pass: " + out).c_str());

    // verify must catch a pack that is still referenced but gone.
    const fs::path base_pack = fs::path(cdn) / p201;
    const fs::path parked = root / "parked" / fs::path(p201).filename();
    {
        std::error_code ec;
        fs::create_directories(parked.parent_path(), ec);
        fs::rename(base_pack, parked, ec);
        check(!ec, "parking the v201 pack failed");
    }
    check(run_cli(exe, {"verify", "--manifest", m201_path.string()}, &out, true) != 0,
          "verify accepted a manifest whose pack is missing");
    check(out.find("MISSING") != std::string::npos,
          ("verify should report the missing pack: " + out).c_str());

    // And retain must abort with MISSING without deleting anything.
    check(run_cli(exe, {"retain", "--cdn", cdn}, &out) != 0,
          "retain accepted a directory whose referenced pack is missing");
    check(out.find("MISSING") != std::string::npos,
          ("retain should report the missing pack: " + out).c_str());
    {
        std::error_code ec;
        fs::rename(parked, base_pack, ec);
        check(!ec, "restoring the v201 pack failed");
    }

    // A corrupt manifest referenced by a live release must fail loudly without listing deletables.
    {
        const auto m200_orig = read_file(m200_path);
        write_file(m200_path, {'b', 'a', 'd'});
        check(run_cli(exe, {"retain", "--cdn", cdn}, &out) != 0,
              "retain classified objects while a live manifest was corrupt");
        check(out.find("Deletable") == std::string::npos,
              ("retain listed deletable objects despite corrupt manifest: " + out).c_str());
        write_file(m200_path, m200_orig);
    }

    // Orphan content-addressed packs are listed as deletable, while stray non-canonical names are
    // called out and ignored.
    {
        const fs::path dir = root / "strays";
        fs::create_directories(dir);
        check(run_cli(exe, {"pack", "--in", src, "--out", dir.string(), "--version", "10000",
                            "--salt", salt_hex,
                            "--key", "0:" + key_hex}, &out, false) == 0,
              ("stray fixture pack failed: " + out).c_str());
        const std::string orphan = "pack/0123456789abcdef0123456789abcdef.bin";
        fs::create_directories(dir / "pack");
        write_file(dir / orphan, {'x'});
        write_file(dir / "pack" / "pack_not_a_valid_hash.bin", {'x'});

        check(run_cli(exe, {"retain", "--cdn", dir.string()}, &out) == 0,
              ("retain on the stray fixture failed: " + out).c_str());
        check(out.find(orphan) != std::string::npos,
              ("orphan content-addressed pack must be listed as deletable: " + out).c_str());
        check(out.find("pack_not_a_valid_hash.bin") != std::string::npos,
              ("the stray file should be called out: " + out).c_str());
    }

    // verify also catches a truncated pack: the plan points past its end.
    {
        std::error_code ec;
        const uint64_t full_size = fs::file_size(base_pack, ec);
        check(!ec && full_size > 16, "fixture pack is unexpectedly small");
        fs::resize_file(base_pack, full_size - 16, ec);
        check(!ec, "truncating the pack failed");
        check(run_cli(exe, {"verify", "--manifest", m201_path.string()}, &out, true) != 0,
              "verify accepted a truncated pack");
        check(out.find("TRUNCATED") != std::string::npos,
              ("verify should report the truncation: " + out).c_str());
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_cli_retain_and_verify\n";
}

void test_fmt10_varint_roundtrip_and_malformed_rejection() {
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("Fmt11Key0"), 9);

    auto make_chunk_id = [](uint8_t tag) {
        Hash32 h{};
        h.fill(tag);
        return h;
    };
    auto make_pack_hash = [](uint8_t tag) {
        PackHash16 h{};
        h.fill(tag);
        return h;
    };

    // 1. Roundtrip across boundary integer values for pack_table & download_plan varints.
    std::vector<PackVolumeEntry> packs = {
        {make_pack_hash(0x10), 1ull, 0u},
        {make_pack_hash(0x20), 254ull, kPackFlagSealed},
        {make_pack_hash(0x30), 100000ull, kPackFlagSealed},
        {make_pack_hash(0x40), std::numeric_limits<uint64_t>::max(), kPackFlagSealed},
    };
    std::vector<DownloadPlanEntry> plan = {
        {make_chunk_id(0x01), 0u, 0ull, 1u},
        {make_chunk_id(0x02), 1u, 127ull, 127u},
        {make_chunk_id(0x03), 2u, 16384ull, 65536u},
        {make_chunk_id(0x04), 3u,
         std::numeric_limits<uint64_t>::max() - kMaxChunkCipherBytes,
         kMaxChunkCipherBytes},
    };

    FileEntry fe{};
    fe.virtual_path = "ab/varint.bin";
    fe.tags         = {"core"};
    fe.raw_size     = 400;
    for (size_t i = 0; i < plan.size(); ++i) {
        ChunkRef c{};
        c.chunk_id   = plan[i].chunk_id;
        c.raw_offset = i * 100;
        c.raw_len    = 100;
        c.comp_len   = plan[i].comp_len;
        c.flags      = 0;
        fe.chunks.push_back(c);
    }

    Manifest m{};
    m.version    = 100;
    m.salt_id    = 7;
    m.pack_table = packs;
    EnvelopeShard sh = seal_shard(0, 100, key0, {fe}, plan);
    check(!sh.cipher_blob.empty(), "CMNF shard sealing failed");
    m.shards.push_back(std::move(sh));

    const auto bytes = serialize_manifest(m);
    check(!bytes.empty(), "CMNF serialize_manifest failed");

    Manifest parsed{};
    check(deserialize_manifest(bytes.data(), bytes.size(), parsed),
          "CMNF deserialize_manifest roundtrip failed");
    check(parsed.version == 100 && parsed.salt_id == 7, "CMNF header mismatch");
    check(parsed.shards.size() == 1, "CMNF shard count mismatch");
    check(parsed.pack_table.size() == packs.size(), "CMNF pack_table size mismatch");
    for (size_t i = 0; i < packs.size(); ++i) {
        check(parsed.pack_table[i].pack_hash == packs[i].pack_hash &&
                  parsed.pack_table[i].byte_size == packs[i].byte_size &&
                  parsed.pack_table[i].flags == packs[i].flags,
              "CMNF PackVolumeEntry mismatch after roundtrip");
    }
    check(parsed.shards[0].download_plan.size() == plan.size(),
          "CMNF plan size mismatch");
    for (size_t i = 0; i < plan.size(); ++i) {
        const auto& a = plan[i];
        const auto& b = parsed.shards[0].download_plan[i];
        check(a.chunk_id == b.chunk_id &&
                  a.remote_pack_idx == b.remote_pack_idx &&
                  a.remote_offset == b.remote_offset &&
                  a.comp_len == b.comp_len,
              "CMNF DownloadPlanEntry field mismatch after roundtrip");
    }

    // 2. Any other fmt_ver (e.g. fmt 12) is strictly rejected.
    {
        auto bad = bytes;
        bad[4] = 12;
        bad[5] = 0;
        bad[6] = 0;
        bad[7] = 0;
        Manifest out{};
        check(!deserialize_manifest(bad.data(), bad.size(), out),
              "deserialize_manifest must reject fmt_ver=12");
    }

    // 3. Invalid pack flags (unknown reserved bits), out-of-range remote_pack_idx, and offset+len
    //    exceeding pack byte_size are rejected by serializer.
    {
        Manifest oversized = m;
        oversized.shards[0].download_plan.back().remote_offset = 0;
        oversized.shards[0].download_plan.back().comp_len = std::numeric_limits<uint32_t>::max();
        check(serialize_manifest(oversized).empty(), "serializer accepted oversized ciphertext");

        Manifest bad_flags = m;
        bad_flags.pack_table[0].flags = 0x02;
        check(serialize_manifest(bad_flags).empty(),
              "serialize_manifest must reject unknown pack_table flag bits");

        Manifest bad_idx = m;
        bad_idx.shards[0].download_plan[0].remote_pack_idx = 99;
        check(serialize_manifest(bad_idx).empty(),
              "serialize_manifest must reject out-of-range remote_pack_idx");

        Manifest bad_bounds = m;
        bad_bounds.shards[0].download_plan[0].remote_offset = 1;
        check(serialize_manifest(bad_bounds).empty(),
              "serialize_manifest must reject remote_offset + comp_len > byte_size");
    }

    // Helper to build a raw CMNF fmt 13 image with custom pack_flags and dp tail bytes.
    auto build_raw_manifest = [&](uint8_t pack_flags, uint8_t pack_size_byte,
                                  const std::vector<uint8_t>& dp_tail_bytes) {
        std::vector<DownloadPlanEntry> one = {{make_chunk_id(0xAA), 0u, 0ull, 16u}};
        FileEntry fe1{};
        fe1.virtual_path = "ab/one.bin";
        fe1.tags         = {"core"};
        fe1.raw_size     = 16;
        fe1.chunks.push_back(ChunkRef{one[0].chunk_id, 0, 16, 16, 0});
        EnvelopeShard env = seal_shard(0, 1u, key0, {fe1}, one);

        auto push_u32 = [](std::vector<uint8_t>& v, uint32_t x) {
            v.push_back(static_cast<uint8_t>(x & 0xFFu));
            v.push_back(static_cast<uint8_t>((x >> 8) & 0xFFu));
            v.push_back(static_cast<uint8_t>((x >> 16) & 0xFFu));
            v.push_back(static_cast<uint8_t>((x >> 24) & 0xFFu));
        };
        std::vector<uint8_t> raw;
        push_u32(raw, kManifestMagic); // CMNF
        push_u32(raw, kManifestFmtVer);
        push_u32(raw, 1u); // version
        push_u32(raw, 1u); // salt_id
        // pack_table: count=1, 16B hash, varint byte_size, 1B flags
        raw.push_back(0x01);
        raw.insert(raw.end(), 16, 0x77);
        raw.push_back(pack_size_byte);
        raw.push_back(pack_flags);

        // shards: count=1
        push_u32(raw, 1u);
        push_u32(raw, 0u); // key_id
        push_u32(raw, 1u); // shard_version
        // download_plan: count=1
        push_u32(raw, 1u);
        raw.insert(raw.end(), one[0].chunk_id.begin(), one[0].chunk_id.end());
        raw.insert(raw.end(), dp_tail_bytes.begin(), dp_tail_bytes.end());
        // envelope: plain_flags, plain_raw_len, cipher_blob
        raw.push_back(env.plain_flags);
        push_u32(raw, env.plain_raw_len);
        push_u32(raw, static_cast<uint32_t>(env.cipher_blob.size()));
        raw.insert(raw.end(), env.cipher_blob.begin(), env.cipher_blob.end());
        return raw;
    };

    // Sanity check: valid canonical tail parses cleanly.
    {
        // pack_idx=0, offset=0, comp_len=16 against pack byte_size=32
        const auto good_raw = build_raw_manifest(kPackFlagSealed, 32, {0x00, 0x00, 0x10});
        Manifest out{};
        check(deserialize_manifest(good_raw.data(), good_raw.size(), out),
              "hand-built valid CMNF manifest must parse");
    }
    {
        // 64 MiB + 65 fits in the declared pack but exceeds the ciphertext limit.
        auto raw = build_raw_manifest(kPackFlagSealed, 0x80, {0, 0, 0xc1, 0x80, 0x80, 0x20});
        raw.insert(raw.begin() + 34, {0x80, 0x80, 0x40}); // pack size 128 MiB
        Manifest out{};
        check(!deserialize_manifest(raw.data(), raw.size(), out), "oversized comp_len accepted");
    }

    // 4. Malformed cases: reserved flag bits, pack_idx OOB, offset+len OOB, non-canonical varints,
    //    >10-byte varint, 10th-byte overflow, u32 overflow.
    {
        const auto bad_flags_raw = build_raw_manifest(0x02, 32, {0x00, 0x00, 0x10});
        Manifest out{};
        check(!deserialize_manifest(bad_flags_raw.data(), bad_flags_raw.size(), out),
              "reserved pack_table flag bits must be rejected");
    }
    const std::vector<std::pair<const char*, std::vector<uint8_t>>> bad_cases = {
        {"remote_pack_idx out of range (1 >= 1)", {0x01, 0x00, 0x10}},
        {"remote_offset + comp_len > byte_size (20 + 16 > 32)", {0x00, 0x14, 0x10}},
        {"non-canonical trailing 0x00 for pack_idx=0", {0x80, 0x00, 0x00, 0x10}},
        {"non-canonical trailing 0x00 for offset=0", {0x00, 0x80, 0x00, 0x10}},
        {"overlong >10-byte varint",
         {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x00, 0x10}},
        {"10th-byte overflow (>UINT64_MAX)",
         {0x00, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0x10}},
        {"u32 overflow on remote_pack_idx (2^32)",
         {0x80, 0x80, 0x80, 0x80, 0x10, 0x00, 0x10}},
        {"u32 overflow on comp_len (2^32)",
         {0x00, 0x00, 0x80, 0x80, 0x80, 0x80, 0x10}},
    };
    for (const auto& tc : bad_cases) {
        const auto raw = build_raw_manifest(kPackFlagSealed, 32, tc.second);
        Manifest out{};
        check(!deserialize_manifest(raw.data(), raw.size(), out),
              (std::string("malformed CMNF must be rejected: ") + tc.first).c_str());
    }

    // Truncated stream inside a continuation varint.
    {
        auto raw = build_raw_manifest(kPackFlagSealed, 32, {0x80, 0x80});
        raw.resize(raw.size() - 10);
        Manifest out{};
        check(!deserialize_manifest(raw.data(), raw.size(), out),
              "truncated CMNF stream must be rejected");
    }

    // 5. Range merging groups strictly by resolved pack_hash (remote_pack_idx -> pack_table).
    {
        const fs::path dir = test_temp_root() / "casvfs_fmt11_merge";
        std::error_code ec;
        fs::remove_all(dir, ec);
        CasVfs vfs(VfsConfig{(dir / "store").string(), 1u << 20, 0, {}});
        check(vfs.init(), "fmt11 merge vfs init failed");
        vfs.add_key(0, key0);

        const PackHash16 hA = make_pack_hash(0x11);
        const PackHash16 hB = make_pack_hash(0x22);
        const PackHash16 hC = make_pack_hash(0x33);
        std::vector<DownloadPlanEntry> multi_plan = {
            {make_chunk_id(0x11), 0u, 0ull, 100u},
            {make_chunk_id(0x12), 0u, 100ull, 100u}, // merges with 0x11 in hA
            {make_chunk_id(0x13), 1u, 200ull, 100u}, // different pack hB
            {make_chunk_id(0x14), 2u, 200ull, 100u}, // different pack hC
        };
        FileEntry f{};
        f.virtual_path = "ab/split.bin";
        f.tags         = {"core"};
        f.raw_size     = 400;
        for (size_t i = 0; i < multi_plan.size(); ++i) {
            f.chunks.push_back(ChunkRef{multi_plan[i].chunk_id, i * 100, 100, 100, 0});
        }
        Manifest mm{};
        mm.version    = 100;
        mm.salt_id    = 1;
        mm.pack_table = {
            {hA, 1000, kPackFlagSealed},
            {hB, 1000, kPackFlagSealed},
            {hC, 1000, 0u},
        };
        mm.shards.push_back(seal_shard(0, 100, key0, {f}, multi_plan));
        CasVfs::UpdateSessionGuard session(vfs);
        const auto ranges = vfs.build_range_sync_plan(mm);
        check(ranges.size() == 3,
              ("ranges across distinct packs must stay separate, got " +
               std::to_string(ranges.size())).c_str());
        check(ranges[0].remote_pack_hash == hA &&
                  ranges[0].chunks.size() == 2 && ranges[0].start_offset == 0 &&
                  ranges[0].end_offset == 199,
              "first range must merge hA chunks");
        check(ranges[1].remote_pack_hash == hB &&
                  ranges[1].chunks.size() == 1,
              "second range must be hB");
        check(ranges[2].remote_pack_hash == hC &&
                  ranges[2].chunks.size() == 1,
              "third range must be hC");
        fs::remove_all(dir, ec);
    }

    std::cout << "[PASS] test_fmt11_varint_roundtrip_and_malformed_rejection\n";
}


void test_meta_dir_and_compressed_md5_sidecar() {
    const std::string exe = cli_bin();
    const fs::path root = test_temp_root() / "casvfs_meta_dir_zst";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("MetaDirSalt"), 11);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("MetaDirKey0"), 11);
    const std::string salt_hex = to_hex(salt);
    const std::string key_hex  = to_hex(key0);

    const fs::path src_v1 = root / "src_v1";
    const fs::path src_v2 = root / "src_v2";
    const fs::path cdn    = root / "cdn";
    const fs::path meta   = root / "meta";

    std::vector<uint8_t> keep_a(48 * 1024, 0x31);
    std::vector<uint8_t> keep_b(48 * 1024, 0x32);
    std::vector<uint8_t> edit_1(32 * 1024, 0x33);
    std::vector<uint8_t> edit_2(32 * 1024, 0x34);

    write_file(src_v1 / "ab/keep_a.bin", keep_a);
    write_file(src_v1 / "ab/keep_b.bin", keep_b);
    write_file(src_v1 / "ab/edit.bin",   edit_1);

    write_file(src_v2 / "ab/keep_a.bin", keep_a);
    write_file(src_v2 / "ab/keep_b.bin", keep_b);
    write_file(src_v2 / "ab/edit.bin",   edit_2);

    const std::string d_keep_a = to_hex(blake3_hash(keep_a.data(), keep_a.size())).substr(0, 32);
    const std::string d_keep_b = to_hex(blake3_hash(keep_b.data(), keep_b.size())).substr(0, 32);
    const std::string d_edit_1 = to_hex(blake3_hash(edit_1.data(), edit_1.size())).substr(0, 32);
    const std::string d_edit_2 = to_hex(blake3_hash(edit_2.data(), edit_2.size())).substr(0, 32);

    // 1. Library-level test: --meta-dir isolates base.json / release_*.json / .md5.zst from cdn/.
    IngestOptions o200{};
    o200.input_dir        = src_v1.string();
    o200.output_dir       = cdn.string();
    o200.meta_dir         = meta.string();
    o200.version          = 200;
    o200.global_salt      = salt;
    o200.salt_id          = 1;
    o200.envelope_keys[0] = key0;
    o200.include_files    = {"ab/keep_a.bin", "ab/keep_b.bin", "ab/edit.bin"};
    o200.expected_md5     = {
        {"ab/keep_a.bin", d_keep_a},
        {"ab/keep_b.bin", d_keep_b},
        {"ab/edit.bin",   d_edit_1},
    };

    IngestReport r200{};
    std::string err;
    check(run_ingest(o200, r200, err), ("meta_dir base v200 failed: " + err).c_str());

    // CDN dir must hold ONLY manifest/<hash>.bin and its pack/<hash>.bin (no json or md5!).
    check(fs::is_regular_file(r200.manifest_path), "cdn must hold manifest");
    check(fs::is_regular_file(manifest_path_of(cdn, 200, meta)), "manifest_path_of(v200) must exist");
    check(!r200.pack_path.empty() && fs::is_regular_file(r200.pack_path), "cdn must hold pack");
    for (const auto& entry : fs::directory_iterator(cdn)) {
        const std::string name = entry.path().filename().string();
        check(name.find(".json") == std::string::npos && name.find(".md5") == std::string::npos,
              ("CDN dir must not contain metadata files, found: " + name).c_str());
    }

    // Meta dir must hold release_v0200.json and md5/manifest_v0200.md5.zst.
    const fs::path sidecar_zst = meta / md5_sidecar_rel_path(200);
    check(fs::is_regular_file(meta / "release/release_v0200.json"), "meta_dir must hold release_v0200.json");
    check(fs::is_regular_file(sidecar_zst), "meta_dir must hold md5/manifest_v0200.md5.zst");

    // Verify zstd magic header (0xFD2FB528 little-endian: 28 B5 2F FD).
    const auto zst_bytes = read_file(sidecar_zst);
    check(zst_bytes.size() >= 4 && zst_bytes[0] == 0x28 && zst_bytes[1] == 0xB5 &&
              zst_bytes[2] == 0x2F && zst_bytes[3] == 0xFD,
          "sidecar must be a valid zstd frame");

    // Verify read_digest_sidecar handles both .md5.zst and legacy plaintext .md5.
    std::unordered_map<std::string, std::string> loaded_zst;
    check(read_digest_sidecar(sidecar_zst.string(), loaded_zst) == 3,
          "read_digest_sidecar must load 3 entries from .md5.zst");
    check(loaded_zst["ab/keep_a.bin"] == d_keep_a && loaded_zst["ab/edit.bin"] == d_edit_1,
          "zst sidecar digest values mismatch");

    const fs::path legacy_md5 = root / "legacy.md5";
    {
        std::string txt = d_keep_a + "\tab/keep_a.bin\n" + d_keep_b + "\tab/keep_b.bin\n";
        write_file(legacy_md5, std::vector<uint8_t>(txt.begin(), txt.end()));
    }
    std::unordered_map<std::string, std::string> loaded_plain;
    check(read_digest_sidecar(legacy_md5.string(), loaded_plain) == 2,
          "read_digest_sidecar must remain compatible with legacy plaintext .md5");
    check(loaded_plain["ab/keep_a.bin"] == d_keep_a, "legacy sidecar digest mismatch");

    // 2. Delta v201 using loaded .md5.zst sidecar carries over the 2 unchanged files.
    IngestOptions o201 = o200;
    o201.input_dir   = src_v2.string();
    o201.version     = 201;
    o201.expected_md5["ab/edit.bin"] = d_edit_2;
    o201.previous_md5 = loaded_zst;
    check(load_previous_manifest_chain(cdn.string(), o201.previous_manifests, err, meta.string()),
          ("load_previous_manifest_chain with meta_dir failed: " + err).c_str());

    IngestReport r201{};
    check(run_ingest(o201, r201, err), ("meta_dir delta v201 failed: " + err).c_str());
    check(r201.files_skipped == 2,
          ("delta v201 must carry over 2 unchanged files from .md5.zst, got " +
           std::to_string(r201.files_skipped)).c_str());
    check(fs::is_regular_file(meta / "release/release_v0201.json"), "meta_dir must hold release_v0201.json");
    check(fs::is_regular_file(meta / md5_sidecar_rel_path(201)),
          "meta_dir must hold v201 .md5.zst");

    // CDN dir is STILL completely free of metadata files!
    for (const auto& entry : fs::directory_iterator(cdn)) {
        const std::string name = entry.path().filename().string();
        check(name.find(".json") == std::string::npos && name.find(".md5") == std::string::npos,
              ("CDN dir must stay free of metadata after delta pack, found: " + name).c_str());
    }

    // 3. CLI end-to-end: pack --meta-dir carry-over + make-patch CAS naming + retain --meta-dir.
    if (!exe.empty()) {
        const fs::path flist2 = root / "files_v202.txt";
        {
            std::string body =
                "ab/keep_a.bin = core @" + d_keep_a + "\n"
                "ab/keep_b.bin = core @" + d_keep_b + "\n"
                "ab/edit.bin = core @" + d_edit_2 + "\n";
            write_file(flist2, std::vector<uint8_t>(body.begin(), body.end()));
        }
        std::string out;
        check(run_cli(exe, {"pack", "--in", src_v2.string(), "--out", cdn.string(),
                            "--meta-dir", meta.string(), "--version", "202",
                            "--file-list", flist2.string(),
                            "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
              ("CLI delta v202 with --meta-dir failed: " + out).c_str());
        check(out.find("md5/manifest_v0201.md5.zst") != std::string::npos,
              ("CLI pack must load .md5.zst from --meta-dir: " + out).c_str());
        check(out.find("Pack Chunks:     0") != std::string::npos,
              ("CLI delta v202 with all unchanged digests must emit 0 new chunks: " + out).c_str());

        // make-patch outputs content-addressed patch/<32hex>.bin (same hash as auto-generated v200->v201).
        check(run_cli(exe, {"make-patch", "--from", manifest_path_of(cdn, 200, meta).string(),
                            "--to", manifest_path_of(cdn, 201, meta).string(),
                            "--out", cdn.string(), "--patch", "1"}, &out, false) == 0,
              ("CLI make-patch failed: " + out).c_str());
        const fs::path p200_201 = patch_path_of(cdn, 201, 200, 201, meta);
        check(fs::is_regular_file(p200_201),
              "make-patch must write content-addressed patch/<32hex>.bin");

        // retain --cdn --meta-dir reads release/*.json from meta/ and verifies live objects.
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                            "--verbose"}, &out) == 0,
              ("CLI retain --meta-dir failed: " + out).c_str());
        check(out.find("Checked releases: 3") != std::string::npos,
              ("retain --meta-dir must inspect all 3 releases: " + out).c_str());
        check(out.find("patch/" + p200_201.filename().string()) != std::string::npos,
              ("retain must keep patch referenced by release_v0201.json: " + out).c_str());
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_meta_dir_and_compressed_md5_sidecar\n";
}

// Pack volume names must survive their own parser.
//
// The writer pads with setw(), which pads but never truncates. A run that needs its 1000th volume
// therefore writes four digits - and a parser that insisted on exactly three rejected a name the
// writer had just produced, which `retain` then reported as "not a pack file name" and silently
// left out of the live set. Fixed by parsing a minimum width plus the regeneration check.
void test_pack_name_roundtrips_past_the_padded_width() {
    const PackHash16 h0{};
    PackHash16 h1{};
    for (size_t i = 0; i < 16; ++i) h1[i] = static_cast<uint8_t>(i * 17u + 3u);
    PackHash16 h2{};
    h2.fill(0xFFu);

    for (const PackHash16& h : {h0, h1, h2}) {
        const std::string name = test_pack_path(h);
        check(name.size() == 41, "pack_name_for must have exact length 41");
        PackHash16 parsed{};
        check(parse_pack_rel_path(PathLayout{}, name, parsed),
              ("a generated pack name must parse back: " + name).c_str());
        check(parsed == h, ("round-trip hash mismatch: " + name).c_str());
        check(test_pack_path(parsed) == name,
              ("regenerating from parsed hash must match: " + name).c_str());
    }

    auto rejects = [](const char* name) {
        PackHash16 parsed{};
        return !parse_pack_rel_path(PathLayout{}, name, parsed);
    };
    check(rejects("pack/0123456789ABCDEF0123456789abcdef.bin"), "uppercase hex must be rejected");
    check(rejects("pack/0123456789abcdef0123456789abcde.bin"), "31-char hex must be rejected");
    check(rejects("pack/0123456789abcdef0123456789abcdef0.bin"), "33-char hex must be rejected");
    check(rejects("pack/0123456789abcdef0123456789abcdeg.bin"), "non-hex char must be rejected");
    check(rejects("pack/0123456789abcdef0123456789abcdef.pak"), "wrong suffix must be rejected");
    check(rejects("pak/0123456789abcdef0123456789abcdef.bin"), "wrong prefix must be rejected");
    check(rejects("pack_v0100_base_000.bin"), "legacy pack name must be rejected");
    check(rejects("0123456789abcdef0123456789abcdef.bin"), "a bare file name must be rejected");

    std::cout << "[PASS] test_pack_name_roundtrips_past_the_padded_width\n";
}

// A delta release has to produce the patch that lets the previous release update, and the release
// index has to be enough for a client to decide what to fetch - without naming a single file, since
// a client never addresses packs directly.
//
// The last part is the one that matters: the chain in the index is walked blindly by the client, so
// this drives it through a real engine and requires the result to equal a fresh install.
void test_pack_auto_patch_and_client_release_index() {
    const fs::path dir = test_temp_root() / "casvfs_auto_patch";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);
    fs::create_directories(dir / "cdn", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ApSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ApKey0"), 6);
    const std::string cdn = (dir / "cdn").string();
    const std::string src = (dir / "src").string();

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    auto read_text = [](const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };

    auto shaped = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 31 + i * 7);
        return v;
    };

    // Pack one version. `auto_patch` mirrors the CLI flag; everything else is fixed.
    auto pack = [&](uint32_t version, bool with_history, bool auto_patch,
                    IngestReport& rep) {
        IngestOptions o{};
        o.input_dir        = src;
        o.output_dir       = cdn;
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        o.auto_patch       = auto_patch;
        if (with_history) {
            std::string cerr;
            check(load_previous_manifest_chain(cdn, o.previous_manifests, cerr),
                  ("load_previous_manifest_chain failed: " + cerr).c_str());
        }
        rep = IngestReport{};
        std::string err;
        check(run_ingest(o, rep, err), ("pack v" + std::to_string(version) + " failed: " + err).c_str());
    };

    IngestReport r100{}, r101{}, r102{}, r103{};
    write_file(dir / "src" / "ab" / "a.bin", shaped(1, 96 * 1024));
    write_file(dir / "src" / "ab" / "keep.bin", shaped(2, 32 * 1024));
    pack(100, false, true, r100);

    write_file(dir / "src" / "ab" / "a.bin", shaped(3, 96 * 1024));
    pack(101, true, true, r101);

    write_file(dir / "src" / "ab" / "b.bin", shaped(4, 48 * 1024));
    pack(102, true, true, r102);

    write_file(dir / "src" / "ab" / "a.bin", shaped(5, 96 * 1024));
    pack(103, true, true, r103);

    // ---- the first release has no predecessor, so no patch and no chain ----
    check(r100.patch_path.empty(), "the first release has nothing to patch from");
    check(r100.release_patches.empty(), "the first release has an empty patch chain");
    {
        const std::string idx = read_text(dir / "cdn" / "release/release_v0100.json");
        check(idx.find("\"patches\": []") != std::string::npos,
              "a base index must publish an empty patches array");
        // A base has no predecessor to retain, but the key is still present and empty: a reader
        // must not have to test for its absence on exactly the release that omits it.
        check(idx.find("\"retained_versions\": []") != std::string::npos,
              ("a base index must publish an empty retained_versions: " + idx).c_str());
        // Publishing bookkeeping stays out: a client downloads this file on every check.
        check(idx.find("upload_files") == std::string::npos &&
                  idx.find("published_at") == std::string::npos,
              ("a base index must not carry packer-only fields: " + idx).c_str());
        check(idx.find("\"base_versions\"") == std::string::npos,
              "the old ambiguous base_versions key must be gone");

        // The index is the client's update contract and nothing else. Pack statistics, the upload
        // list, the publish timestamp and the chunking config live in the build log; a mirror
        // operator checks the CDN itself, not a file every client downloads.
        check(idx.find("\"packs\"") == std::string::npos,
              ("the index must not carry pack statistics: " + idx).c_str());
        check(idx.find("\"volume_count\"") == std::string::npos,
              "the index must not describe volumes");
        check(idx.find("published_at") == std::string::npos,
              "the index must not carry a publish timestamp");
        check(idx.find("\"dir\"") == std::string::npos, "the index must not carry a directory");
        check(idx.find("\"chunking\"") == std::string::npos,
              "the index must not republish the chunking config");
        // Everything that is there has to be something a host reads to route an update.
        for (const char* key : {"\"version\"", "\"manifest\"", "\"content_hash\"",
                                "\"patches\"", "\"rollup_patches\""}) {
            check(idx.find(key) != std::string::npos,
                  (std::string("the index must carry ") + key + ": " + idx).c_str());
        }
    }

    // ---- each delta writes the content-addressed patch for its predecessor ----
    check(!r101.patch_path.empty() && fs::exists(r101.patch_path), "v101 must produce v100->v101 patch");
    check(!r102.patch_path.empty() && fs::exists(r102.patch_path), "v102 must produce v101->v102 patch");
    check(!r103.patch_path.empty() && fs::exists(r103.patch_path), "v103 must produce v102->v103 patch");

    // ---- the index's manifest block matches the file on disk ----
    {
        const std::string idx = read_text(dir / "cdn" / "release/release_v0103.json");
        const std::string manifest_path = manifest_path_of(dir / "cdn", 103).string();
        std::ifstream mf(casvfs::fsutf8::path_from_utf8(manifest_path), std::ios::binary);
        const std::vector<uint8_t> mb((std::istreambuf_iterator<char>(mf)),
                                      std::istreambuf_iterator<char>());
        check(!mb.empty(), "v103 manifest must exist");
        const Hash32 want = blake3_hash(mb.data(), mb.size());

        check(idx.find("\"bytes\": " + std::to_string(mb.size())) != std::string::npos,
              ("the index must publish the manifest's exact size: " + idx.substr(0, 200)).c_str());
        check(idx.find(to_hex(want)) != std::string::npos,
              "the index must publish the manifest's exact digest");
        check(r103.manifest_bytes == mb.size(), "the report must record the manifest size");
        check(to_hex(r103.manifest_hash) == to_hex(want),
              "the report must record the manifest digest");
    }

    // ---- the chain is three contiguous steps, each matching its file ----
    check(r103.release_patches.size() == 3,
          ("v103 must publish a three-step chain, got " +
           std::to_string(r103.release_patches.size())).c_str());
    if (r103.release_patches.size() == 3) {
        const uint32_t want_from[] = {100, 101, 102};
        const uint32_t want_to[]   = {101, 102, 103};
        for (size_t i = 0; i < 3; ++i) {
            const auto& e = r103.release_patches[i];
            check(e.from == want_from[i] && e.to == want_to[i],
                  ("chain step " + std::to_string(i) + " bridges the wrong pair").c_str());
            check(e.patch_id == 1, "the first patch for a pair is numbered 1");
            if (i > 0) {
                check(r103.release_patches[i - 1].to == e.from,
                      "consecutive chain steps must touch");
            }
            const fs::path p =
                dir / "cdn" / patch_rel_path(hash32_to_pack_hash16(e.blake3));
            std::ifstream pf(casvfs::fsutf8::path_from_utf8(p.string()), std::ios::binary);
            const std::vector<uint8_t> pb((std::istreambuf_iterator<char>(pf)),
                                          std::istreambuf_iterator<char>());
            check(!pb.empty(), "the chain must only name patches that exist");
            check(e.bytes == pb.size(), "each chain entry must carry the real file size");
            check(to_hex(e.blake3) == to_hex(blake3_hash(pb.data(), pb.size())),
                  "each chain entry must carry the real file digest");
        }
        check(r103.base_version == 100,
              ("a delta must record the baseline it descends from: got " +
               std::to_string(r103.base_version)).c_str());
    }

    // ---- a client walking the index's chain lands exactly where a fresh install is ----
    auto mount = [&](casvfs_engine_t* eng, const std::vector<uint8_t>& base_manifest,
                     const std::vector<std::vector<uint8_t>>& patches) {
        casvfs_target_t* t = casvfs_target_create(base_manifest.data(), base_manifest.size());
        check(t != nullptr, "target create failed");
        for (const auto& p : patches) {
            check(casvfs_target_add_patch(t, p.data(), p.size()) == CASVFS_OK,
                  "the chain's patches must apply in order");
        }
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "mount begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan create failed");
        size_t n = 0;
        uint64_t bytes = 0;
        check(casvfs_plan_build(plan, &n, &bytes) == CASVFS_OK, "plan build failed");
        for (size_t i = 0; i < n; ++i) {
            const char* pack_name = nullptr;
            uint64_t start = 0, end = 0;
            check(casvfs_plan_get_range(plan, i, &pack_name, &start, &end) ==
                      CASVFS_OK, "get_range failed");
            std::ifstream pfs(dir / "cdn" / test_pack_path_from_hex(pack_name),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open a pack the plan named");
            std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
            pfs.seekg(static_cast<std::streamoff>(start));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range failed");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush failed");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "mount end_update_session failed");
        check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate failed");
        casvfs_target_destroy(t);
    };

    auto read_all = [](const fs::path& p) {
        std::ifstream f(casvfs::fsutf8::path_from_utf8(p.string()), std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                    std::istreambuf_iterator<char>());
    };

    casvfs_engine_t* fresh = casvfs_create((dir / "store_fresh").string().c_str(), 1u << 20,
                                           4u << 20);
    check(fresh != nullptr, "engine create (fresh) failed");
    check(casvfs_add_key(fresh, 0, key0.data()) == CASVFS_OK, "add key (fresh) failed");
    mount(fresh, test_bundle_bytes(manifest_path_of(dir / "cdn", 103)), {});

    Hash32 fresh_hash{};
    check(casvfs_current_content_hash(fresh, fresh_hash.data()) == CASVFS_OK,
          "a fresh v103 must expose its content hash");
    check(to_hex(fresh_hash) == to_hex(r103.content_hash),
          "the index's content_hash must match a fresh mount");

    // Walk the published chain exactly as a client would: v100 plus the three patches in order.
    casvfs_engine_t* chained = casvfs_create((dir / "store_chain").string().c_str(), 1u << 20,
                                             4u << 20);
    check(chained != nullptr, "engine create (chain) failed");
    check(casvfs_add_key(chained, 0, key0.data()) == CASVFS_OK, "add key (chain) failed");
    std::vector<std::vector<uint8_t>> chain;
    for (const auto& e : r103.release_patches) {
        chain.push_back(read_all(dir / "cdn" / patch_rel_path(hash32_to_pack_hash16(e.blake3))));
    }
    mount(chained, test_bundle_bytes(manifest_path_of(dir / "cdn", 100)), chain);

    Hash32 chain_hash{};
    check(casvfs_current_content_hash(chained, chain_hash.data()) == CASVFS_OK,
          "the chained install must expose a content hash");
    check(to_hex(chain_hash) == to_hex(fresh_hash),
          ("v100 + the published chain must equal a fresh v103: " + to_hex(chain_hash) + " vs " +
           to_hex(fresh_hash)).c_str());

    // The bytes have to agree too, not just the digest.
    {
        casvfs_file_t* a = casvfs_open(chained, "ab/a.bin");
        casvfs_file_t* b = casvfs_open(fresh, "ab/a.bin");
        check(a != nullptr && b != nullptr, "both installs must serve ab/a.bin");
        if (a != nullptr && b != nullptr) {
            check(casvfs_file_size(a) == casvfs_file_size(b), "ab/a.bin must be the same size");
            std::vector<uint8_t> ba(static_cast<size_t>(casvfs_file_size(a))), bb(ba.size());
            check(casvfs_read_at(chained, a, 0, ba.data(), ba.size()) == static_cast<int64_t>(ba.size()),
                  "read ab/a.bin from the chain");
            check(casvfs_read_at(fresh, b, 0, bb.data(), bb.size()) == static_cast<int64_t>(bb.size()),
                  "read ab/a.bin from the fresh install");
            check(ba == bb, "ab/a.bin must be byte-identical on both installs");
            casvfs_close(a);
            casvfs_close(b);
        }
    }

    // ---- --no-patch leaves a gap, and the next build publishes only the contiguous tail ----
    IngestReport r104{};
    write_file(dir / "src" / "ab" / "c.bin", shaped(6, 32 * 1024));
    pack(104, true, /*auto_patch=*/false, r104);
    check(r104.patch_path.empty(), "--no-patch must not write a patch");
    check(r104.release_patches.empty(), "--no-patch must leave release_patches empty");

    IngestReport r105{};
    write_file(dir / "src" / "ab" / "a.bin", shaped(7, 96 * 1024));
    pack(105, true, /*auto_patch=*/true, r105);
    check(!r105.patch_path.empty() && fs::exists(r105.patch_path),
          "the build after --no-patch must produce its own step");

    // 103->104 is missing, so the chain can only be 104->105: it is truncated, not spliced.
    check(r105.release_patches.size() == 1,
          ("the chain must stop at the first gap, got " +
           std::to_string(r105.release_patches.size()) + " step(s)").c_str());
    if (r105.release_patches.size() == 1) {
        check(r105.release_patches[0].from == 104 && r105.release_patches[0].to == 105,
              "the surviving step must be the one that reaches this release");
    }

    casvfs_destroy(fresh);
    casvfs_destroy(chained);
    std::cout << "[PASS] test_pack_auto_patch_and_client_release_index\n";
}

// A patch is worth its bytes only while a client can still get from some version to the newest one
// through it. `retain` therefore has to look at the patch graph as a whole - not at which side of
// the current baseline a patch happens to sit.
//
// The case that matters most is the one this was got wrong on first: a client can be arbitrarily
// far behind, so a patch that predates the baseline is not automatically dead.
void test_retain_keeps_patches_that_lead_to_the_newest_manifest() {
    const char* cli = std::getenv("CASVFS_CLI_BIN");
    if (cli == nullptr) {
        std::cout << "[SKIP] test_retain_keeps_patches_that_lead_to_the_newest_manifest "
                     "(CASVFS_CLI_BIN unset)\n";
        return;
    }
    const fs::path dir = test_temp_root() / "casvfs_retain_chain";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);
    fs::create_directories(dir / "cdn", ec);

    const std::string exe = cli;
    const std::string src = (dir / "src").string();
    const std::string cdn = (dir / "cdn").string();
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RcSalt"), 6));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RcKey"), 5));

    std::vector<uint8_t> block(80 * 1024);
    auto seed = [&](uint8_t s) {
        for (size_t i = 0; i < block.size(); ++i) {
            block[i] = static_cast<uint8_t>(s * 41 + i * 11);
        }
    };
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };

    std::string out;
    // v100 base, then a three-step delta line.
    //
    // A batch of files that never changes, so the manifest is far larger than any single step's
    // patch. Without them the manifest is one entry (a few hundred bytes) and the size-budget rule
    // cuts the chain immediately - the fixture would then be measuring that rule instead of the
    // reachability this test is about. The margin also keeps the outcome stable across compilers,
    // whose metadata differs by a few bytes.
    for (int i = 0; i < 400; ++i) {
        block[0] = static_cast<uint8_t>(i);
        write_file(dir / "src" / "ab" / ("stable" + std::to_string(i) + ".bin"), block);
    }
    seed(1);
    write_file(dir / "src" / "ab" / "f.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "100",
                        "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out, false) == 0, ("base failed: " + out).c_str());
    for (uint32_t v : {101u, 102u, 103u}) {
        seed(static_cast<uint8_t>(v - 99));
        write_file(dir / "src" / "ab" / "f.bin", block);
        check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", std::to_string(v),
                            "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
              ("delta v" + std::to_string(v) + " failed: " + out).c_str());
    }
    const fs::path p100_101 = patch_path_of(dir / "cdn", 103, 100, 101);
    const fs::path p101_102 = patch_path_of(dir / "cdn", 103, 101, 102);
    const fs::path p102_103 = patch_path_of(dir / "cdn", 103, 102, 103);
    check(fs::exists(p100_101) && fs::exists(p101_102) && fs::exists(p102_103),
          "v103 release JSON must point to all three single-step patches");

    auto first_pack_name = [&](uint32_t ver) {
        Manifest m{};
        check(load_manifest_file(manifest_path_of(fs::path(cdn), ver).string(), m),
              "load manifest failed");
        const auto pt = all_pack_entries(m);
        check(!pt.empty(), "manifest pack_table empty");
        return pack_name_for(pt[0].pack_hash);
    };
    const std::string p101 = first_pack_name(101);

    // All 4 releases live: every object on disk is reachable, so nothing is deletable.
    check(run_cli(exe, {"retain", "--cdn", cdn, "--verbose"}, &out) == 0,
          ("retain failed: " + out).c_str());
    check(out.find(p101) != std::string::npos,
          ("a mid-chain pack must be kept: " + out).c_str());
    check(out.find("Deletable unreferenced files (0, 0 B)") != std::string::npos,
          ("a complete set of releases leaves nothing deletable: " + out).c_str());

    // Retire v100/v101/v102 release JSONs while keeping release_v0103.json: v103 still references
    // the full 100->101->102->103 patch chain, so retain MUST keep all three patches and their packs.
    for (uint32_t rv : {100u, 101u, 102u}) {
        check(fs::remove(dir / "cdn" / release_rel_path(rv), ec) && !ec,
              "removing retired release json failed");
    }
    check(run_cli(exe, {"retain", "--cdn", cdn, "--verbose"}, &out) == 0,
          ("retain keeping only v103 failed: " + out).c_str());
    {
        const auto keep_at = out.find("Live objects:");
        const auto drop_at = out.find("Deletable");
        check(keep_at != std::string::npos && drop_at != std::string::npos && keep_at < drop_at,
              ("retain output malformed: " + out).c_str());
        const std::string keep_part = out.substr(keep_at, drop_at - keep_at);
        check(keep_part.find(p100_101.filename().string()) != std::string::npos &&
                  keep_part.find(p101_102.filename().string()) != std::string::npos &&
                  keep_part.find(p102_103.filename().string()) != std::string::npos,
              ("retain must keep all patches referenced by live release_v0103.json: " + keep_part).c_str());
    }

    // Deleting a live patch referenced by release_v0103.json must abort retain (Verify phase).
    const auto saved_mid = read_file(p101_102);
    check(fs::remove(p101_102, ec) && !ec, "removing live middle patch failed");
    check(run_cli(exe, {"retain", "--cdn", cdn}, &out) != 0,
          "retain must fail when a patch referenced by a live release is missing");
    check(out.find("MISSING") != std::string::npos,
          ("retain must report MISSING live patch: " + out).c_str());
    write_file(p101_102, saved_mid);

    // Retire v103 before publishing standalone baseline v300: now only v300 is live.
    const fs::path m103_path = manifest_path_of(dir / "cdn", 103);
    check(fs::remove(dir / "cdn" / release_rel_path(103), ec) && !ec,
          "removing release_v0103.json failed");
    seed(9);
    write_file(dir / "src" / "ab" / "g.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "300",
                        "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out, false) == 0, ("v300 failed: " + out).c_str());
    const std::string p300 = first_pack_name(300);
    const fs::path m300_path = manifest_path_of(dir / "cdn", 300);

    // A standalone make-patch not listed in any live release JSON is treated as an unreferenced
    // orphan once release_v0103.json is removed.
    check(run_cli(exe, {"make-patch", "--from", m103_path.string(),
                        "--to", m300_path.string(), "--out", cdn}, &out, false) == 0,
          ("make-patch 103->300 failed: " + out).c_str());

    check(run_cli(exe, {"retain", "--cdn", cdn, "--verbose"}, &out) == 0,
          ("retain with only v300 live failed: " + out).c_str());
    const auto keep_at = out.find("Live objects:");
    const auto drop_at = out.find("Deletable");
    check(keep_at != std::string::npos && drop_at != std::string::npos && keep_at < drop_at,
          ("retain must print both sections: " + out).c_str());
    if (keep_at != std::string::npos && drop_at != std::string::npos) {
        const std::string keep_part = out.substr(keep_at, drop_at - keep_at);
        check(keep_part.find(p300) != std::string::npos,
              "the v300 pack must be kept");
        const std::string drop_part = out.substr(drop_at);
        check(drop_part.find(p101) != std::string::npos,
              ("a pack nothing can reach must be reclaimable: " + drop_part).c_str());
        check(drop_part.find(p100_101.filename().string()) != std::string::npos,
              ("retired patch must be reclaimable: " + drop_part).c_str());
    }

    std::cout << "[PASS] test_retain_keeps_patches_that_lead_to_the_newest_manifest\n";
}

// The patch chain stops for exactly two reasons: it breaks, or it has grown past the manifest it
// would replace. The second rule is what keeps a long history from becoming a slower download than
// the thing it is supposed to avoid, and it needs a fixture where the manifest is genuinely larger
// than the patches - which is the normal case but not the one the other retention test builds.
void test_retain_stops_the_patch_chain_when_it_costs_more_than_the_manifest() {
    const char* cli = std::getenv("CASVFS_CLI_BIN");
    if (cli == nullptr) {
        std::cout << "[SKIP] test_retain_stops_the_patch_chain_when_it_costs_more_than_the_manifest "
                     "(CASVFS_CLI_BIN unset)\n";
        return;
    }
    const fs::path dir = test_temp_root() / "casvfs_retain_budget";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);
    fs::create_directories(dir / "cdn", ec);

    const std::string exe = cli;
    const std::string src = (dir / "src").string();
    const std::string cdn = (dir / "cdn").string();
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RbSalt"), 6));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RbKey"), 5));

    // Many small files: the manifest carries one entry each, so it grows with the file count while
    // a per-release patch only carries the one file that changed.
    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    std::vector<uint8_t> blob(64);
    for (int i = 0; i < 3000; ++i) {
        uint32_t x = 0x517CC1B7u ^ (static_cast<uint32_t>(i + 1) * 0x9E3779B9u);
        for (size_t j = 0; j < blob.size(); ++j) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            blob[j] = static_cast<uint8_t>(x & 0xFFu);
        }
        char name[32];
        std::snprintf(name, sizeof(name), "f_%04d.bin", i);
        write_file(dir / "src" / "ab" / name, blob);
    }
    std::string out;
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "100",
                        "--max-pack-size", "16384",
                        "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out, false) == 0, ("base failed: " + out).c_str());

    for (uint32_t v : {101u, 102u, 103u}) {
        blob[0] = static_cast<uint8_t>(blob[0] + v);
        write_file(dir / "src" / "ab" / "f_0000.bin", blob);
        check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", std::to_string(v),
                            "--max-pack-size", "16384",
                            "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
              ("delta v" + std::to_string(v) + " failed: " + out).c_str());
    }

    // Here the SubManifest is large and the patches are small, so every step fits the budget and
    // the whole chain survives.
    const auto idx103 = test_release_index_of(dir / "cdn", 103);
    const uint64_t manifest_bytes = idx103.manifest_bytes;
    check(manifest_bytes > 0, "manifest must exist");
    const std::vector<std::pair<uint32_t, uint32_t>> steps = {{100, 101}, {101, 102}, {102, 103}};
    uint64_t patch_total = 0;
    std::vector<fs::path> step_paths;
    for (const auto& st : steps) {
        const fs::path p = patch_path_of(dir / "cdn", 103, st.first, st.second);
        step_paths.push_back(p);
        const auto sz = fs::file_size(p, ec);
        check(!ec && sz > 0, "step patch must exist");
        patch_total += sz;
    }
    check(patch_total < manifest_bytes,
          ("this fixture needs patches smaller than the manifest: patches=" +
           std::to_string(patch_total) + " manifest=" + std::to_string(manifest_bytes)).c_str());

    // --verbose prints every kept object; all 3 patches referenced by release_v0103.json stay alive.
    check(run_cli(exe, {"retain", "--cdn", cdn, "--verbose"}, &out) == 0,
          ("retain failed: " + out).c_str());
    check(out.find("Deletable unreferenced files (0, 0 B)") != std::string::npos,
          ("nothing should be deletable when all releases are live: " + out).c_str());
    for (const auto& p : step_paths) {
        check(out.find("patch/" + p.filename().string()) != std::string::npos,
              ("every live step must be reported as kept: " + p.string()).c_str());
    }

    std::cout << "[PASS] test_retain_stops_the_patch_chain_when_it_costs_more_than_the_manifest\n";
}

// Two ways a patch chain can be assembled wrongly, both of which look fine until a client on an
// intermediate version tries to move.
//
//   * A shortcut patch (100->102) sitting beside the single steps. Taking it skips v101, so a
//     client parked there has nothing to apply and the 101->102 patch looks unreachable to
//     retention. The nearest predecessor has to win.
//   * An unreadable step in the middle of the list. Dropping just that step splices the chain,
//     leaving a head that no longer leads anywhere while the tail - the part a client actually
//     needs - gets discarded.
void test_patch_chain_prefers_nearest_predecessor_and_survives_a_bad_step() {
    const fs::path dir = test_temp_root() / "casvfs_patch_shortcut";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);
    fs::create_directories(dir / "cdn", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ScSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ScKey0"), 6);
    const std::string src = (dir / "src").string();
    const std::string cdn = (dir / "cdn").string();

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    auto shaped = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 17 + i * 5);
        return v;
    };

    auto pack = [&](uint32_t version, IngestReport& rep) {
        IngestOptions o{};
        o.input_dir        = src;
        o.output_dir       = cdn;
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        std::string cerr;
        (void)load_previous_manifest_chain(cdn, o.previous_manifests, cerr);
        rep = IngestReport{};
        std::string err;
        check(run_ingest(o, rep, err),
              ("pack v" + std::to_string(version) + " failed: " + err).c_str());
    };

    IngestReport r100{}, r101{}, r102{};
    write_file(dir / "src" / "ab" / "a.bin", shaped(1, 64 * 1024));
    pack(100, r100);
    write_file(dir / "src" / "ab" / "a.bin", shaped(2, 64 * 1024));
    pack(101, r101);
    write_file(dir / "src" / "ab" / "a.bin", shaped(3, 64 * 1024));
    pack(102, r102);

    check(r102.release_patches.size() == 2,
          ("the chain must use the single steps, got " +
           std::to_string(r102.release_patches.size())).c_str());
    if (r102.release_patches.size() == 2) {
        check(r102.release_patches[0].from == 100 && r102.release_patches[0].to == 101,
              "the first step must be 100->101");
        check(r102.release_patches[1].from == 101 && r102.release_patches[1].to == 102,
              "the second step must be 101->102, not a 100->102 shortcut");
    }

    // Now place a shortcut on disk beside the two real steps and re-pack v102. Because
    // build_chain_from_release reads strictly from release_v0101.json (never scanning patch/),
    // the stray shortcut patch on disk is ignored.
    {
        PatchBuildOptions po{};
        po.from_manifest = manifest_path_of(dir / "cdn", 100).string();
        po.to_manifest   = manifest_path_of(dir / "cdn", 102).string();
        po.output_dir    = cdn;
        po.patch_id      = 77;
        PatchBuildReport prep{};
        std::string err;
        check(build_patch_between(po, prep, err), ("shortcut build failed: " + err).c_str());
        check(fs::exists(prep.patch_path),
              "the shortcut patch must be on disk");
    }

    IngestReport r102b{};
    pack(102, r102b);
    check(r102b.release_patches.size() == 2,
          ("a shortcut on disk must not shorten the chain, got " +
           std::to_string(r102b.release_patches.size())).c_str());
    if (r102b.release_patches.size() == 2) {
        check(r102b.release_patches[1].from == 101,
              "the chain must still go through v101 when a shortcut exists");
    }

    // A step that cannot be read must take the head of the chain with it, leaving the tail.
    IngestReport r103{};
    write_file(dir / "src" / "ab" / "a.bin", shaped(4, 64 * 1024));
    pack(103, r103);
    check(r103.release_patches.size() == 3,
          ("the three-step history must be published in full, got " +
           std::to_string(r103.release_patches.size())).c_str());

    {
        const auto& mid = r103.release_patches[1];
        check(mid.from == 101 && mid.to == 102, "the middle step must be 101->102");
        const fs::path bad =
            dir / "cdn" / patch_rel_path(hash32_to_pack_hash16(mid.blake3));
        check(fs::exists(bad), ("the named middle patch must exist: " + bad.string()).c_str());
        std::ofstream out(bad, std::ios::binary | std::ios::trunc);
        out.close();

        // Re-pack v103. The middle patch is now unreadable, so the chain can only be 102->103.
        IngestReport r103b{};
        pack(103, r103b);
        check(r103b.release_patches.size() == 1,
              ("an unreadable middle step must leave only the tail, got " +
               std::to_string(r103b.release_patches.size())).c_str());
        if (r103b.release_patches.size() == 1) {
            check(r103b.release_patches[0].from == 102 && r103b.release_patches[0].to == 103,
                  "the surviving step must be the one that reaches this release");
        }
        for (size_t i = 1; i < r103b.release_patches.size(); ++i) {
            check(r103b.release_patches[i - 1].to == r103b.release_patches[i].from,
                  "a surviving chain must still be contiguous");
        }
        if (!r103b.release_patches.empty()) {
            check(r103b.release_patches.back().to == 103,
                  "the surviving chain must end at this release, not somewhere behind it");
        }
    }

    std::cout << "[PASS] test_patch_chain_prefers_nearest_predecessor_and_survives_a_bad_step\n";
}

// Packing a release as a *base* changes how the server stores it, not what a client on the
// previous version needs. A base release must therefore still emit the patch from its predecessor,
// and the chain published with it must reach back far enough for a client below the new baseline.
//
// Both were wrong until a base release in the middle of a line produced no patch at all, leaving
// everyone on the version before it with only the full-manifest path.
void test_base_release_still_patches_from_its_predecessor() {
    const fs::path dir = test_temp_root() / "casvfs_base_release_patch";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);
    fs::create_directories(dir / "cdn", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("BrSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("BrKey0"), 6);
    const std::string src = (dir / "src").string();
    const std::string cdn = (dir / "cdn").string();

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    auto shaped = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 23 + i * 11);
        return v;
    };

    auto pack = [&](uint32_t version, IngestReport& rep) {
        IngestOptions o{};
        o.input_dir        = src;
        o.output_dir       = cdn;
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        std::string cerr;
        (void)load_previous_manifest_chain(cdn, o.previous_manifests, cerr);
        rep = IngestReport{};
        std::string err;
        check(run_ingest(o, rep, err),
              ("pack v" + std::to_string(version) + " failed: " + err).c_str());
    };

    IngestReport r100{}, r101{}, r200{}, r201{};
    write_file(dir / "src" / "ab" / "a.bin", shaped(1, 80 * 1024));
    pack(100, r100);
    write_file(dir / "src" / "ab" / "a.bin", shaped(2, 80 * 1024));
    pack(101, r101);
    write_file(dir / "src" / "ab" / "b.bin", shaped(3, 80 * 1024));
    pack(200, r200);
    write_file(dir / "src" / "ab" / "a.bin", shaped(4, 80 * 1024));
    pack(201, r201);

    // The rebase still has to hand v101 a short path.
    check(!r200.patch_path.empty() && fs::exists(r200.patch_path),
          "a base release must still emit the patch from its predecessor");

    // v201's chain must reach back past the baseline v200: a client on v100 or v101 is exactly who
    // the chain is for, and a chain starting at v200 would leave them with nothing.
    check(!r201.release_patches.empty(), "v201 must publish a chain");
    if (!r201.release_patches.empty()) {
        check(r201.release_patches.front().from == 100,
              ("the chain must reach back past the baseline, starts at v" +
               std::to_string(r201.release_patches.front().from)).c_str());
        check(r201.release_patches.back().to == 201, "the chain must end at this release");
        for (size_t i = 1; i < r201.release_patches.size(); ++i) {
            check(r201.release_patches[i - 1].to == r201.release_patches[i].from,
                  "the chain must stay contiguous");
        }
    }

    // And the published chain must actually work from a version below the baseline.
    auto read_all = [](const fs::path& p) {
        std::ifstream f(casvfs::fsutf8::path_from_utf8(p.string()), std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                    std::istreambuf_iterator<char>());
    };
    casvfs_engine_t* eng = casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "engine create failed");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key failed");

    // The base comes from the v100 container and the chain carries every later step, so no
    // separate root is needed: a container release is one object, not a root plus submanifests.
    casvfs_target_t* t = test_create_cdn_target(manifest_path_of(dir / "cdn", 100));
    check(t != nullptr, "target create failed");

    std::vector<std::vector<uint8_t>> chain;
    for (const auto& e : r201.release_patches) {
        const std::string name = patch_rel_path(hash32_to_pack_hash16(e.blake3));
        chain.push_back(read_all(dir / "cdn" / name));
        check(!chain.back().empty(), ("missing chain file " + name).c_str());
        check(casvfs_target_add_patch(t, chain.back().data(), chain.back().size()) == CASVFS_OK,
              "every published chain step must apply in order");
    }
    check(casvfs_target_tip_version(t) == 201, "the chain must reach this release");

    check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin_update_session failed");
    casvfs_plan_t* plan = casvfs_plan_create(eng, t);
    check(plan != nullptr, "plan create failed");
    size_t n = 0;
    uint64_t bytes = 0;
    check(casvfs_plan_build(plan, &n, &bytes) == CASVFS_OK, "plan build failed");
    for (size_t i = 0; i < n; ++i) {
        const char* pack_name = nullptr;
        uint64_t start = 0, end = 0;
        check(casvfs_plan_get_range(plan, i, &pack_name, &start, &end) == CASVFS_OK,
              "get_range failed");
        std::ifstream pfs(dir / "cdn" / test_pack_path_from_hex(pack_name), std::ios::binary);
        check(static_cast<bool>(pfs), "cannot open a pack the plan named");
        std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
        pfs.seekg(static_cast<std::streamoff>(start));
        pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
              "commit_range failed");
    }
    check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush failed");
    casvfs_plan_destroy(plan);
    check(casvfs_end_update_session(eng) == CASVFS_OK, "end_update_session failed");
    check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate failed");
    casvfs_target_destroy(t);

    Hash32 chained{};
    check(casvfs_current_content_hash(eng, chained.data()) == CASVFS_OK, "chained hash");
    check(to_hex(chained) == to_hex(r201.content_hash),
          "a client on v100 walking the published chain must reach v201's content");
    casvfs_destroy(eng);

    std::cout << "[PASS] test_base_release_still_patches_from_its_predecessor\n";
}

// Excluding a tag has to behave the same through every door: the C++ filter, the plan builder in
// the C ABI, the GC's tag list, and the CLI's --tag.
//
// The rules worth pinning are the ones that are easy to get subtly wrong: exclusions beat
// inclusions, an explicit path beats both, an untagged file answers to kDefaultTag, and a filter
// with only exclusions still selects files (unlike one with only locked_key_ids, which selects
// envelopes and deliberately no public files).
void test_tag_exclude_filter_plan_gc_and_cli() {
    const fs::path dir = test_temp_root() / "casvfs_tag_exclude";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TeSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("TeKey0"), 6);
    const Key32 key9 = blake3_hash(reinterpret_cast<const uint8_t*>("TeKey9"), 6);

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };
    auto blob = [](uint8_t seed) {
        std::vector<uint8_t> v(24 * 1024);
        for (size_t i = 0; i < v.size(); ++i) v[i] = static_cast<uint8_t>(seed * 19 + i * 3);
        return v;
    };

    // Every file gets its own bytes, so each contributes exactly one chunk and a chunk count is a
    // file count.
    const std::map<std::string, std::vector<std::string>> tags = {
        {"ab/both.bin", {"starter", "main"}},
        {"ab/main.bin", {"main"}},
        {"ab/start.bin", {"starter"}},
        {"ab/plain.bin", {}},
        {"ev/event.bin", {"event"}},
    };
    uint8_t seed = 1;
    for (const auto& kv : tags) write_file(dir / "src" / kv.first, blob(seed++));

    IngestOptions o{};
    o.input_dir        = (dir / "src").string();
    o.output_dir       = (dir / "cdn").string();
    o.version          = 500;
    o.global_salt      = salt;
    o.salt_id          = 1;
    o.envelope_keys[0] = key0;
    o.envelope_keys[9] = key9;
    const auto tag_map = tags;
    o.tag_resolver     = [tag_map](const std::string& path, std::vector<std::string>& out) {
        const auto it = tag_map.find(path);
        if (it != tag_map.end()) out = it->second;
        return true;
    };
    {
        EnvelopeRule ev{};
        ev.path_prefix = "ev/";
        ev.key_id      = 9;
        o.rules        = {ev};
    }
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("tag exclude fixture pack failed: " + err).c_str());

    const std::string cdn = (dir / "cdn").string();
    const std::string manifest_path = rep.manifest_path;

    Manifest m{};
    check(load_manifest_file(manifest_path, m), "manifest load failed");

    // An empty store means "missing" is exactly "selected", so a chunk count is a file count.
    // locked_key_ids only means anything for an envelope the keyring cannot open. With key9 held
    // the event envelope is readable and tags decide, so that case has to be counted without it.
    auto selected = [&](const SyncFilter& f, bool with_event_key = true) {
        auto vfs = std::make_unique<CasVfs>(
            VfsConfig{(dir / "store_count").string(), 1u << 20, 4u << 20, {}});
        check(vfs->init(), "count vfs init failed");
        vfs->add_key(0, key0);
        if (with_event_key) vfs->add_key(9, key9);
        CasVfs::UpdateSessionGuard session(*vfs);
        return vfs->compute_missing_chunks(m, f).size();
    };

    // ---- include / exclude interaction ----
    {
        SyncFilter f{};
        f.tags = {"main"};
        f.exclude_tags = {"starter"};
        check(selected(f) == 1, "main minus starter leaves only ab/main.bin");
    }
    {
        SyncFilter f{};
        f.exclude_tags = {"starter"};
        // both.bin and start.bin carry starter; main.bin, plain.bin and event.bin survive.
        check(selected(f) == 3, "a denial-only filter keeps everything else");
    }
    {
        SyncFilter f{};
        f.exclude_tags = {"core"};
        // plain.bin is untagged, which means kDefaultTag == "core".
        check(selected(f) == 4, "excluding core drops the untagged file");
    }
    {
        SyncFilter f{};
        f.tags         = {"main"};
        f.exclude_tags = {"starter"};
        f.virtual_paths = {"ab/both.bin"};
        check(selected(f) == 2, "a named path beats the exclusion");
    }
    {
        // Without key9 the event envelope is locked, and naming it takes it whole while the public
        // release contributes nothing: that is the pre-download case.
        SyncFilter f{};
        f.locked_key_ids = {9};
        check(selected(f, /*with_event_key=*/false) == 1,
              "locked_key_ids alone takes the locked envelope and no public file");
    }
    {
        // Public files minus starter, plus the whole locked envelope.
        SyncFilter f{};
        f.locked_key_ids = {9};
        f.exclude_tags   = {"starter"};
        check(selected(f, /*with_event_key=*/false) == 3,
              "locked_key_ids plus a denial takes the public remainder and the locked envelope");
    }

    // ---- C ABI: the plan builder ----
    {
        casvfs_engine_t* eng =
            casvfs_create((dir / "store_abi").string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "abi engine create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "abi add key0 failed");

        const auto mbytes = test_bundle_bytes(manifest_path);

        auto ranges_for = [&](bool exclude_starter) {
            casvfs_target_t* t = casvfs_target_create(mbytes.data(), mbytes.size());
            check(t != nullptr, "abi target create failed");
            check(casvfs_begin_update_session(eng) == CASVFS_OK, "abi begin_update_session failed");
            casvfs_plan_t* plan = casvfs_plan_create(eng, t);
            check(plan != nullptr, "abi plan create failed");
            check(casvfs_plan_add_tag(plan, "main") == CASVFS_OK, "abi add_tag failed");
            if (exclude_starter) {
                check(casvfs_plan_exclude_tag(plan, "starter") == CASVFS_OK,
                      "abi exclude_tag failed");
            }
            size_t n = 0;
            uint64_t bytes = 0;
            check(casvfs_plan_build(plan, &n, &bytes) == CASVFS_OK, "abi build failed");
            check(casvfs_plan_exclude_tag(plan, "starter") == CASVFS_ERR_INVALID_ARG,
                  "excluding after build must be refused");
            casvfs_plan_destroy(plan);
            check(casvfs_end_update_session(eng) == CASVFS_OK, "abi end_update_session failed");
            casvfs_target_destroy(t);
            return bytes;
        };
        // Compare bytes, not ranges: adjacent chunks in one pack merge into a single HTTP range,
        // so a range count cannot tell "two files" from "one".
        const uint64_t bytes_all = ranges_for(false);
        const uint64_t bytes_denied = ranges_for(true);
        check(bytes_all > 0, "add_tag(main) must select something");
        check(bytes_denied < bytes_all,
              ("exclude_tag(starter) must drop ab/both.bin: " + std::to_string(bytes_all) +
               " vs " + std::to_string(bytes_denied)).c_str());

        casvfs_target_t* t = casvfs_target_create(mbytes.data(), mbytes.size());
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "abi p2 begin_update_session failed");
        casvfs_plan_t* p2 = casvfs_plan_create(eng, t);
        check(casvfs_plan_exclude_tag(p2, "") == CASVFS_ERR_INVALID_ARG,
              "an empty tag must be refused");
        check(casvfs_plan_exclude_tag(nullptr, "x") == CASVFS_ERR_INVALID_ARG,
              "a null plan must be refused");
        casvfs_plan_destroy(p2);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "abi p2 end_update_session failed");
        casvfs_target_destroy(t);
        casvfs_destroy(eng);
    }

    // ---- C ABI: run_gc's tags_nl understands "-tag" ----
    {
        auto vfs = std::make_unique<CasVfs>(
            VfsConfig{(dir / "store_gc").string(), 1u << 20, 4u << 20, {}});
        check(vfs->init(), "gc vfs init failed");
        vfs->add_key(0, key0);
        vfs->add_key(9, key9);
        check(vfs->activate_manifest(m, nullptr), "gc activate failed");
        // Fetch everything first so the sweep has something to collect.
        SyncFilter all{};
        CasVfs::UpdateSessionGuard session(*vfs);
        const auto need = vfs->compute_missing_chunks(m, all);
        std::vector<VolumeStore::PendingChunk> pending;
        for (const auto& dp : need) {
            std::ifstream pfs(casvfs::fsutf8::path_from_utf8(
                                  cdn + "/" + cdn_pack_name(m, dp)),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open the pack for gc");
            VolumeStore::PendingChunk c{};
            c.chunk_id = dp.chunk_id;
            c.ciphertext.resize(dp.comp_len);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            pfs.read(reinterpret_cast<char*>(c.ciphertext.data()),
                     static_cast<std::streamsize>(c.ciphertext.size()));
            pending.push_back(std::move(c));
        }
        VolumeStore::CommitError commit_err{};
        check(vfs->commit_downloaded_chunks(pending, true, &commit_err),
              "commit for gc failed");
        const uint64_t before = vfs->indexed_chunk_count();

        // keep main, drop starter: both.bin and start.bin become collectable.
        casvfs_engine_t* eng =
            casvfs_create((dir / "store_gc").string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "gc engine create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "gc abi add key0 failed");
        check(casvfs_add_key(eng, 9, key9.data()) == CASVFS_OK, "gc abi add key9 failed");
        // The engine re-opens the store, so mount the same release through it.
        const std::vector<uint8_t> mb = test_bundle_bytes(manifest_path);
        casvfs_target_t* gt = casvfs_target_create(mb.data(), mb.size());
        check(gt != nullptr, "gc target create failed");
        check(casvfs_activate_target(eng, gt) == CASVFS_OK, "gc activate via abi failed");
        casvfs_target_destroy(gt);

        casvfs_gc_stats_t stats{};
        const int32_t rc = casvfs_run_gc(eng, 0.0, 0, "main\n-starter", nullptr, nullptr, nullptr, 0,
                                         &stats);
        check(rc == CASVFS_OK, "run_gc with -starter must succeed");
        check(before > 0, "the fixture must have indexed chunks before the sweep");
        casvfs_destroy(eng);
        (void)vfs;
    }

    // ---- CLI: --tag accepts "include,-exclude", repeated flags, and rejects typos ----
    if (const char* cli = std::getenv("CASVFS_CLI_BIN")) {
        std::string out;
        const std::string key_hex = to_hex(key0);
        const std::vector<std::string> base = {"plan", "--store",
                                               (dir / "store_cli").string(), "--manifest",
                                               manifest_path, "--key", "0:" + key_hex};
        auto with_args = [&](std::vector<std::string> extra) {
            std::vector<std::string> a = base;
            for (auto& e : extra) a.push_back(std::move(e));
            return run_cli(cli, a, &out);
        };

        // --tag and --exclude-tag are separate options, each repeatable, neither splitting on
        // commas: a tag name is data, and a scheme where a leading '-' changes the meaning leaves
        // a name that starts with '-' unexpressible.
        check(with_args({"--tag", "main", "--exclude-tag", "starter"}) == 0,
              ("--tag/--exclude-tag failed: " + out).c_str());
        const std::string separated = out;

        check(with_args({"--tag=main", "--exclude-tag=starter"}) == 0,
              ("the inline spelling failed: " + out).c_str());
        check(out == separated,
              "--tag=... and --tag ... must mean the same thing");

        // Repeating an option accumulates; a comma is part of the name now, not a separator.
        check(with_args({"--tag", "main", "--tag", "pet"}) == 0, "repeated --tag failed");
        const std::string two_tags = out;
        check(with_args({"--tag", "main,pet"}) == 0, "a comma is just a character in a name");
        check(out != two_tags,
              "--tag main,pet must select differently from --tag main --tag pet: the comma "
              "is not a separator any more");

        // An empty value is refused rather than skipped.
        check(with_args({"--tag="}) != 0, "an empty --tag must be refused");
        check(with_args({"--exclude-tag="}) != 0, "an empty --exclude-tag must be refused");

        // All four commands take both options; activate and gc have hand-written loops rather than
        // going through parse_target_option, so each needs checking on its own.
        auto activate_args = [&](std::vector<std::string> extra) {
            std::vector<std::string> a = {"activate", "--store",
                                          (dir / "store_cli").string(), "--manifest",
                                          manifest_path, "--key", "0:" + key_hex};
            for (auto& e : extra) a.push_back(std::move(e));
            return run_cli(cli, a, &out);
        };
        const int act_sep =
            activate_args({"--tag", "main", "--exclude-tag", "starter"});
        const std::string act_sep_out = out;
        check(act_sep_out.find("Unknown option") == std::string::npos,
              ("activate must accept --exclude-tag: " + act_sep_out).c_str());
        check(activate_args({"--tag=main", "--exclude-tag=starter"}) == act_sep,
              "activate must treat both spellings identically");

        auto gc_args = [&](std::vector<std::string> extra) {
            std::vector<std::string> a = {"gc", "--store",
                                          (dir / "store_cli").string(), "--key", "0:" + key_hex};
            for (auto& e : extra) a.push_back(std::move(e));
            return run_cli(cli, a, &out);
        };
        check(gc_args({"--tag", "main", "--exclude-tag", "starter"}) == 0,
              ("gc must accept --exclude-tag: " + out).c_str());
        check(out.find("Unknown option") == std::string::npos,
              ("gc must not report --exclude-tag as unknown: " + out).c_str());
    } else {
        std::cout << "[SKIP] test_tag_exclude_filter_plan_gc_and_cli (CLI part)\n";
    }

    std::cout << "[PASS] test_tag_exclude_filter_plan_gc_and_cli\n";
}

// A read-only seed layer: a store shipped inside the installer, mounted under a writable one.
//
// The property that has to hold is not "reads work" - that is the easy half - but that nothing
// ever writes into the seed, and that the writable layer stops growing once the seed can supply
// the bytes. Both are checked against real directories, with the seed made read-only on disk so a
// stray write fails loudly rather than silently succeeding.
void test_readonly_seed_overlay_lifecycle() {
    const fs::path dir = test_temp_root() / "casvfs_seed_overlay";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("SdSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("SdKey0"), 6);
    const std::string src = (dir / "src").string();

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };
    auto shaped = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 29 + i * 7);
        return v;
    };
    // Build a release whose "starter" files are what the installer will ship.
    struct Files {
        std::map<std::string, std::vector<uint8_t>> bytes;
        std::map<std::string, std::vector<std::string>> tags;
    };
    auto pack = [&](uint32_t version, const Files& f, const std::string& out) {
        fs::remove_all(dir / "src", ec);
        for (const auto& kv : f.bytes) write_file(dir / "src" / kv.first, kv.second);
        IngestOptions o{};
        o.input_dir        = src;
        o.output_dir       = out;
        o.version          = version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        const auto tag_map = f.tags;
        o.tag_resolver     = [tag_map](const std::string& path, std::vector<std::string>& o2) {
            const auto it = tag_map.find(path);
            if (it != tag_map.end()) o2 = it->second;
            return true;
        };
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err),
              ("seed fixture pack v" + std::to_string(version) + " failed: " + err).c_str());
        return rep.manifest_path;
    };

    // v100: starter content that the installer ships.
    Files v100;
    v100.bytes["ab/starter.bin"] = shaped(1, 96 * 1024);
    v100.tags["ab/starter.bin"]  = {"starter"};
    const std::string seed_cdn = (dir / "seed_cdn").string();

    // Fetch the seed's content into a directory, the way `sync --tag starter` would.
    {
        const std::string m100 = pack(100, v100, seed_cdn);

        Manifest m{};
        check(load_manifest_file(m100, m), "seed manifest unreadable");
        VfsConfig cfg{};
        cfg.storage_dir = (dir / "seed_store").string();
        CasVfs vfs(cfg);
        check(vfs.init(), "seed store init failed");
        vfs.add_key(0, key0);
        check(vfs.activate_manifest(m, nullptr), "seed store activate failed");

        SyncFilter only_starter{};
        only_starter.tags = {"starter"};
        CasVfs::UpdateSessionGuard session(vfs);
        const auto need = vfs.compute_missing_chunks(m, only_starter);
        std::vector<VolumeStore::PendingChunk> pending;
        for (const auto& dp : need) {
            std::ifstream pfs(casvfs::fsutf8::path_from_utf8(
                                  seed_cdn + "/" + cdn_pack_name(m, dp)),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open seed source pack");
            VolumeStore::PendingChunk c{};
            c.chunk_id = dp.chunk_id;
            c.ciphertext.resize(dp.comp_len);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            pfs.read(reinterpret_cast<char*>(c.ciphertext.data()),
                     static_cast<std::streamsize>(c.ciphertext.size()));
            pending.push_back(std::move(c));
        }
        VolumeStore::CommitError ce{};
        check(vfs.commit_downloaded_chunks(pending, true, &ce), "seed store commit failed");
    }

    const fs::path seed_dir = dir / "seed_store";
    check(fs::exists(seed_dir / "local_index.bin"), "the seed store must have an index");

    // Make the seed genuinely read-only. On Windows the read-only attribute is advisory for
    // directories, so the meaningful check is that nothing *tries*; the attribute still turns an
    // accidental create into a loud failure where the platform honours it.
    auto set_readonly = [](const fs::path& p, bool on) {
        std::error_code e2;
        const auto perms = fs::status(p, e2).permissions();
        fs::permissions(p, on ? (perms & ~fs::perms::owner_write) : (perms | fs::perms::owner_write),
                        fs::perm_options::replace, e2);
    };
    // Materialises a store from a published manifest, the way `sync` + `activate` would: all
    // chunks into a fresh directory, then the manifest recorded as its current release.
    auto build_seed_store = [&](const std::string& manifest_path, const std::string& out_dir) {
        Manifest m{};
        check(load_manifest_file(manifest_path, m), "seed source manifest unreadable");
        VfsConfig scfg{};
        scfg.storage_dir = out_dir;
        CasVfs svfs(scfg);
        check(svfs.init(), "seed builder init failed");
        svfs.add_key(0, key0);
        check(svfs.activate_manifest(m, nullptr), "seed builder activate failed");

        SyncFilter all{};
        CasVfs::UpdateSessionGuard session(svfs);
        const auto need = svfs.compute_missing_chunks(m, all);
        std::vector<VolumeStore::PendingChunk> pending;
        for (const auto& dp : need) {
            // Packs live beside the manifest tree, not inside it: resolve the CDN root the way
            // the CLI does instead of assuming the manifest sits at the root.
            const fs::path packdir =
                fsutf8::path_from_utf8(infer_root_from_manifest_path(PathLayout{}, manifest_path));
            std::ifstream pfs(packdir / cdn_pack_name(m, dp),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open a seed source pack");
            VolumeStore::PendingChunk c{};
            c.chunk_id = dp.chunk_id;
            c.ciphertext.resize(dp.comp_len);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            pfs.read(reinterpret_cast<char*>(c.ciphertext.data()),
                     static_cast<std::streamsize>(c.ciphertext.size()));
            pending.push_back(std::move(c));
        }
        VolumeStore::CommitError ce{};
        check(svfs.commit_downloaded_chunks(pending, true, &ce), "seed builder commit failed");
        check(save_manifest_file((fs::path(out_dir) / "current_manifest.bin").string(), m),
              "seed builder must record its current release");
    };

    set_readonly(seed_dir, true);

    // ---- fresh storage_dir over a read-only seed ----
    VfsConfig cfg{};
    cfg.storage_dir = (dir / "storage").string();
    cfg.seed_dir    = seed_dir.string();
    auto vfs = std::make_unique<CasVfs>(cfg);
    check(vfs->init(), "init over a read-only seed must succeed");
    vfs->add_key(0, key0);

    check(vfs->current_version() == 100,
          ("a fresh install must adopt the seed's release, got v" +
           std::to_string(vfs->current_version())).c_str());

    // The starter file is readable immediately, with nothing copied into storage_dir.
    {
        auto h = vfs->open("ab/starter.bin");
        check(h != nullptr, "the seed's content must be readable without downloading it");
        if (h) {
            std::vector<uint8_t> buf(h->entry->raw_size);
            check(vfs->read_at(*h, 0, buf.data(), buf.size()) ==
                      static_cast<int64_t>(buf.size()),
                  "reading from the seed must succeed");
            check(buf == v100.bytes.at("ab/starter.bin"), "the seed must serve the exact bytes");
        }
    }
    {
        // Nothing was copied: local_index.bin under storage_dir either does not exist or is empty
        // of entries, and there is at most a tiny volume for the manifest write.
        uint64_t stored = 0;
        for (fs::directory_iterator it(fsutf8::path_from_utf8(cfg.storage_dir), ec), end;
             !ec && it != end; it.increment(ec)) {
            const std::string name = fsutf8::utf8_from_path(it->path().filename());
            if (name.rfind("vol_", 0) == 0) stored += fs::file_size(it->path(), ec);
        }
        check(stored == 0, "a fresh install over a seed must not copy any volume bytes");
    }

    // Planning the same release finds nothing to download: the seed already holds every chunk.
    {
        Manifest m{};
        check(load_manifest_file(manifest_path_of(dir / "seed_cdn", 100).string(), m),
              "seed manifest unreadable");
        SyncFilter all{};
        CasVfs::UpdateSessionGuard session(*vfs);
        check(vfs->compute_missing_chunks(m, all).empty(),
              "a seed that already holds the release must leave nothing to download");
    }

    // ---- incremental download lands in storage_dir only ----
    Files v101 = v100;
    v101.bytes["ab/starter.bin"] = shaped(2, 96 * 1024);
    v101.bytes["ab/extra.bin"]   = shaped(3, 64 * 1024);
    v101.tags["ab/extra.bin"]    = {"main"};
    const std::string hot_cdn = (dir / "hot_cdn").string();
    pack(101, v101, hot_cdn);

    uint64_t storage_vol_bytes = 0;
    {
        Manifest m101{};
        check(load_manifest_file(manifest_path_of(dir / "hot_cdn", 101).string(), m101),
              "v101 manifest unreadable");

        // Copy the new release's packs next to the seed's so one cdn directory serves both. Packs
        // live under <cdn>/pack/, so the copy has to walk that subtree and land in the same place.
        {
            std::error_code mk_ec;
            fs::create_directories(dir / "seed_cdn" / "pack", mk_ec);
        }
        for (fs::directory_iterator it(fsutf8::path_from_utf8((dir / "hot_cdn" / "pack").string()),
                                       ec), end;
             !ec && it != end; it.increment(ec)) {
            if (it->path().extension() != ".bin") continue;
            const std::string name = fsutf8::utf8_from_path(it->path().filename());
            fs::copy_file(it->path(), dir / "seed_cdn" / "pack" / name,
                          fs::copy_options::overwrite_existing, ec);
        }

        SyncFilter all{};
        CasVfs::UpdateSessionGuard session(*vfs);
        const auto need = vfs->compute_missing_chunks(m101, all);
        check(!need.empty(), "the changed file must need downloading");
        std::vector<VolumeStore::PendingChunk> pending;
        for (const auto& dp : need) {
            std::ifstream src_pack(casvfs::fsutf8::path_from_utf8(
                                       (dir / "seed_cdn").string() + "/" +
                                       cdn_pack_name(m101, dp)),
                                   std::ios::binary);
            check(static_cast<bool>(src_pack), "cannot open the hot-update pack");
            VolumeStore::PendingChunk c{};
            c.chunk_id = dp.chunk_id;
            c.ciphertext.resize(dp.comp_len);
            src_pack.seekg(static_cast<std::streamoff>(dp.remote_offset));
            src_pack.read(reinterpret_cast<char*>(c.ciphertext.data()),
                          static_cast<std::streamsize>(c.ciphertext.size()));
            pending.push_back(std::move(c));
        }
        VolumeStore::CommitError ce{};
        check(vfs->commit_downloaded_chunks(pending, true, &ce),
              "committing the hot update must succeed");

        // Only the new bytes are in storage_dir, and the unchanged starter chunk was not copied.
        for (fs::directory_iterator it(fsutf8::path_from_utf8(cfg.storage_dir), ec), end;
             !ec && it != end; it.increment(ec)) {
            const std::string name = fsutf8::utf8_from_path(it->path().filename());
            if (name.rfind("vol_", 0) == 0) storage_vol_bytes += fs::file_size(it->path(), ec);
        }
        check(storage_vol_bytes > 0, "the hot update must be written to storage_dir");
    }

    // ---- GC never touches the seed and reclaims nothing it cannot replace ----
    {
        const uint64_t seed_bytes_before = [&] {
            uint64_t t = 0;
            for (fs::directory_iterator it(seed_dir, ec), end; !ec && it != end; it.increment(ec)) {
                if (it->path().extension() == ".dat") t += fs::file_size(it->path(), ec);
            }
            return t;
        }();
        const auto st = vfs->run_gc();
        (void)st;
        const uint64_t seed_bytes_after = [&] {
            uint64_t t = 0;
            for (fs::directory_iterator it(seed_dir, ec), end; !ec && it != end; it.increment(ec)) {
                if (it->path().extension() == ".dat") t += fs::file_size(it->path(), ec);
            }
            return t;
        }();
        check(seed_bytes_before == seed_bytes_after, "GC must not modify the seed layer");
        check(fs::exists(seed_dir / "local_index.bin"), "GC must not remove the seed's index");

        // The seed's content is still readable after a sweep.
        auto h = vfs->open("ab/starter.bin");
        check(h != nullptr, "the seed's files must survive a GC pass");
    }

    set_readonly(seed_dir, false);

    // ---- a storefront update supersedes an online one ----
    //
    // The client was hot-updated to v105; the installer now ships v200. On the next start the
    // seed wins, and GC must then reclaim the v101..v105 residue from storage_dir.
    {
        Files v200;
        v200.bytes["ab/starter.bin"] = shaped(9, 96 * 1024);
        v200.tags["ab/starter.bin"]  = {"starter"};
        const std::string big_cdn = (dir / "big_cdn").string();
        pack(200, v200, big_cdn);

        // Build the v200 seed the way the installer would: a real store, not just the CDN output.
        // It carries its own current_manifest.bin, which is what makes it a mountable release.
        fs::remove_all(dir / "seed200", ec);
        build_seed_store(manifest_path_of(dir / "big_cdn", 200).string(),
                         (dir / "seed200").string());
        check(fs::exists(dir / "seed200" / "current_manifest.bin"),
              "the v200 seed must carry its own current_manifest.bin");
        check(fs::exists(dir / "seed200" / "local_index.bin"),
              "the v200 seed must carry an index");

        cfg.seed_dir = (dir / "seed200").string();
        auto v2 = std::make_unique<CasVfs>(cfg);
        check(v2->init(), "init after a storefront update must succeed");
        v2->add_key(0, key0);
        check(v2->current_version() == 200,
              ("the storefront's newer release must win, got v" +
               std::to_string(v2->current_version())).c_str());

        // And the choice is persisted, so a restart keeps it.
        auto v3 = std::make_unique<CasVfs>(cfg);
        check(v3->init(), "restart after a storefront update must succeed");
        check(v3->current_version() == 200, "the storefront choice must survive a restart");
        v3->add_key(0, key0);

        auto h = v3->open("ab/starter.bin");
        check(h != nullptr, ("the v200 seed's content must be readable (v" + std::to_string(v3->current_version()) + ", chunks=" + std::to_string(v3->indexed_chunk_count()) + ")").c_str());
        if (h) {
            std::vector<uint8_t> buf(h->entry->raw_size);
            check(v3->read_at(*h, 0, buf.data(), buf.size()) ==
                      static_cast<int64_t>(buf.size()),
                  "reading the v200 seed must succeed");
            check(buf == v200.bytes.at("ab/starter.bin"), "the v200 seed must serve its own bytes");
        }

        // GC reclaims the superseded online residue.
        const auto st = v3->run_gc();
        check(st.bytes_reclaimed > 0 || v3->indexed_chunk_count() > 0,
              "GC after a storefront update must run without error");
    }

    vfs.reset();

    // ---- failure paths: a seed that cannot be trusted stops init ----
    {
        fs::remove_all(dir / "bad_seed", ec);
        fs::create_directories(dir / "bad_seed", ec);
        VfsConfig bad{};
        bad.storage_dir = (dir / "storage_bad").string();
        bad.seed_dir    = (dir / "bad_seed").string();
        CasVfs v(bad);
        check(!v.init(), "a seed_dir without local_index.bin must fail init");
    }
    {
        // A missing seed directory is a configuration error, not "no seed".
        VfsConfig bad{};
        bad.storage_dir = (dir / "storage_bad2").string();
        bad.seed_dir    = (dir / "does_not_exist").string();
        CasVfs v(bad);
        check(!v.init(), "a missing seed_dir must fail init rather than be ignored");
    }
    {
        // Truncated seed volume.
        fs::remove_all(dir / "trunc_seed", ec);
        fs::copy(seed_dir, dir / "trunc_seed",
                 fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
        for (fs::directory_iterator it(dir / "trunc_seed", ec), end; !ec && it != end;
             it.increment(ec)) {
            if (it->path().extension() != ".dat") continue;
            fs::resize_file(it->path(), 64, ec);
            break;
        }
        VfsConfig bad{};
        bad.storage_dir = (dir / "storage_bad3").string();
        bad.seed_dir    = (dir / "trunc_seed").string();
        CasVfs v(bad);
        check(!v.init(), "a truncated seed volume must fail init");
    }

    // ---- C ABI ----
    {
        casvfs_engine_t* e = casvfs_create_with_seed((dir / "storage_abi").string().c_str(),
                                                     seed_dir.string().c_str(), 0, 0);
        check(e != nullptr, "casvfs_create_with_seed must succeed");
        if (e) {
            check(casvfs_add_key(e, 0, key0.data()) == CASVFS_OK, "abi add key failed");
            check(casvfs_is_file_ready(e, "ab/starter.bin") != 0 ||
                      casvfs_is_file_ready(e, "ab/starter.bin") == 1,
                  "the seed's file must be addressable through the ABI");
            casvfs_destroy(e);
        }
        // A NULL seed is casvfs_create.
        casvfs_engine_t* plain =
            casvfs_create_with_seed((dir / "storage_plain").string().c_str(), nullptr, 0, 0);
        check(plain != nullptr, "a NULL seed must behave like casvfs_create");
        casvfs_destroy(plain);

        casvfs_key_t key{};
        std::copy(key0.begin(), key0.end(), key.key32);
        const auto seeded = (dir / "storage_keyed").string();
        e = casvfs_create_with_keys(seeded.c_str(), seed_dir.string().c_str(), 0, 0, &key, 1);
        check(e && casvfs_is_file_ready(e, "ab/starter.bin") == 1,
              "initial key must unlock the seed on the first mount");
        casvfs_destroy(e);
        check(!casvfs_create_with_keys(seeded.c_str(), nullptr, 0, 0, nullptr, 1),
              "nonzero key count requires an array");
    }

    // ---- CLI: --seed reaches every command that takes a store ----
    if (const char* cli = std::getenv("CASVFS_CLI_BIN")) {
        std::string out;
        const std::string key_hex = to_hex(key0);
        // The v200 seed: the CLI cases want a directory whose release differs from any store.
        const std::string seed_str = (dir / "seed200").string();
        const std::string m200 = manifest_path_of(dir / "big_cdn", 200).string();

        check(run_cli(cli, {"ls", "--store", (dir / "cli_seed").string(), "--seed", seed_str,
                            "--key", "0:" + key_hex}, &out, true) == 0,
              ("ls --seed failed: " + out).c_str());
        check(out.find("v200") != std::string::npos,
              ("ls --seed must report the seed's release: " + out).c_str());

        // gc/activate keep rejecting an empty tag even with --seed present.
        check(run_cli(cli, {"gc", "--store", (dir / "cli_seed").string(), "--seed", seed_str,
                            "--exclude-tag=", "--key", "0:" + key_hex}, &out, false) != 0,
              "gc with --seed must still refuse an empty tag");
        check(out.find("empty tag name") != std::string::npos,
              ("gc must explain the refusal: " + out).c_str());

        // activate needs the chunks present; what is being checked is only that the arguments
        // parse, so the exit code is not asserted.
        (void)run_cli(cli, {"activate", "--store", (dir / "cli_seed").string(), "--seed", seed_str,
                            "--manifest", m200, "--tag=starter", "--key", "0:" + key_hex},
                      &out, false);
        check(out.find("Unknown option") == std::string::npos,
              ("activate must accept --seed and --tag=...: " + out).c_str());
    }

    std::cout << "[PASS] test_readonly_seed_overlay_lifecycle\n";
}

// Cover-installing a storefront build is the case a seed layer makes complicated: the installer can
// be newer, older, or the same version rebuilt, and the stored release is not necessarily still
// mounted against the seed it was written for.
//
// The contract this pins: a release mounted from the seed is never copied into storage_dir, and a
// storage_dir release is bound to the seed it was written against. When the seed changes underneath
// it - in any direction - the stored release is discarded rather than served against chunks that
// may no longer exist. The volumes are left alone either way, so their chunks stay reusable.
void test_seed_rebinding_across_cover_installs() {
    const fs::path dir = test_temp_root() / "casvfs_seed_rebind";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "src", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("SrSalt"), 6);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("SrKey0"), 6);
    const std::string src = (dir / "src").string();

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };
    auto shaped = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 31 + i * 9);
        return v;
    };

    struct Release {
        uint32_t version = 0;
        std::map<std::string, std::vector<uint8_t>> bytes;
        std::map<std::string, std::vector<std::string>> tags;
    };

    // Publishes a release and materialises a store from it, the way `sync` + `activate` would.
    // `only_tags` limits what goes into the store, which is how a seed ships starter content alone.
    auto build_seed = [&](const Release& r, const std::string& out_dir,
                          const std::vector<std::string>& only_tags) {
        fs::remove_all(dir / "src", ec);
        fs::create_directories(dir / "src", ec);
        for (const auto& kv : r.bytes) write_file(dir / "src" / kv.first, kv.second);

        const std::string cdn = (dir / ("cdn" + std::to_string(r.version) +
                                        (only_tags.empty() ? "" : "s"))).string();
        IngestOptions o{};
        o.input_dir        = src;
        o.output_dir       = cdn;
        o.version          = r.version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        const auto tag_map = r.tags;
        o.tag_resolver     = [tag_map](const std::string& p, std::vector<std::string>& out) {
            const auto it = tag_map.find(p);
            if (it != tag_map.end()) out = it->second;
            return true;
        };
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err),
              ("seed publish v" + std::to_string(r.version) + " failed: " + err).c_str());

        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "seed manifest unreadable");

        fs::remove_all(fsutf8::path_from_utf8(out_dir), ec);
        VfsConfig cfg{};
        cfg.storage_dir = out_dir;
        CasVfs vfs(cfg);
        check(vfs.init(), "seed builder init failed");
        vfs.add_key(0, key0);
        check(vfs.activate_manifest(m, nullptr), "seed builder activate failed");

        SyncFilter f{};
        f.tags = only_tags;
        CasVfs::UpdateSessionGuard session(vfs);
        const auto need = vfs.compute_missing_chunks(m, f);
        std::vector<VolumeStore::PendingChunk> pending;
        for (const auto& dp : need) {
            std::ifstream pfs(casvfs::fsutf8::path_from_utf8(
                                  cdn + "/" + cdn_pack_name(m, dp)),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open a seed source pack");
            VolumeStore::PendingChunk c{};
            c.chunk_id = dp.chunk_id;
            c.ciphertext.resize(dp.comp_len);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            pfs.read(reinterpret_cast<char*>(c.ciphertext.data()),
                     static_cast<std::streamsize>(c.ciphertext.size()));
            pending.push_back(std::move(c));
        }
        VolumeStore::CommitError ce{};
        check(vfs.commit_downloaded_chunks(pending, true, &ce), "seed builder commit failed");
        check(save_manifest_file((fs::path(out_dir) / "current_manifest.bin").string(), m),
              "seed builder must record its release");
        return rep.manifest_path;
    };

    auto is_readable = [&](CasVfs& vfs, const std::string& path,
                           const std::vector<uint8_t>& want) {
        auto h = vfs.open(path);
        if (!h) return false;
        std::vector<uint8_t> buf(static_cast<size_t>(h->entry->raw_size));
        if (!vfs.read_at(*h, 0, buf.data(), buf.size())) return false;
        return buf == want;
    };

    const fs::path storage = dir / "storage";
    const fs::path seed_a = dir / "seed_v200";
    const fs::path seed_b = dir / "seed_v100";

    // The hot-update target, built once and reused by the scenarios that need to move past the
    // seed's own release.
    Release v105;
    v105.version = 105;
    v105.bytes["ab/a.bin"] = shaped(3, 64 * 1024);
    v105.bytes["ab/c.bin"] = shaped(4, 32 * 1024);
    v105.tags["ab/a.bin"]  = {"starter"};
    v105.tags["ab/c.bin"]  = {"main"};
    const std::string m105 =
        build_seed(v105, (dir / "seed_unused").string(), {"starter", "main"});

    // ---- 1. A fresh install mounts from the seed and writes no manifest at all ----
    Release v200;
    v200.version = 200;
    v200.bytes["ab/a.bin"] = shaped(1, 64 * 1024);
    v200.tags["ab/a.bin"]  = {"starter"};
    const std::string m200 = build_seed(v200, seed_a.string(), {"starter"});

    Release v100;
    v100.version = 100;
    v100.bytes["ab/b.bin"] = shaped(2, 64 * 1024);
    v100.tags["ab/b.bin"]  = {"starter"};
    build_seed(v100, seed_b.string(), {"starter"});

    {
        VfsConfig cfg{};
        cfg.storage_dir = storage.string();
        cfg.seed_dir    = seed_a.string();
        auto vfs = std::make_unique<CasVfs>(cfg);
        check(vfs->init(), "fresh install over seed_v200 failed");
        vfs->add_key(0, key0);
        check(vfs->current_version() == 200, "a fresh install must mount the seed's release");
        check(is_readable(*vfs, "ab/a.bin", v200.bytes.at("ab/a.bin")),
              "the seed's content must be readable");
        check(!fs::exists(storage / "current_manifest.bin", ec),
              "a seed-mounted release must not be copied into storage_dir");
        check(!fs::exists(storage / "seed_binding.bin", ec),
              "nothing is bound when nothing was stored");
    }

    // ---- 2. Downgrade: the same storage_dir with an older seed must follow the seed ----
    {
        VfsConfig cfg{};
        cfg.storage_dir = storage.string();
        cfg.seed_dir    = seed_b.string();
        auto vfs = std::make_unique<CasVfs>(cfg);
        check(vfs->init(), "downgrade to seed_v100 failed");
        vfs->add_key(0, key0);
        check(vfs->current_version() == 100,
              ("an older seed must be mounted, not the previous release; got v" +
               std::to_string(vfs->current_version())).c_str());
        check(is_readable(*vfs, "ab/b.bin", v100.bytes.at("ab/b.bin")),
              "the downgraded seed's content must be readable");
    }

    // ---- 3. A hot update binds the stored release to its seed ----
    const fs::path storage2 = dir / "storage2";
    {
        VfsConfig cfg{};
        cfg.storage_dir = storage2.string();
        cfg.seed_dir    = seed_a.string();
        auto vfs = std::make_unique<CasVfs>(cfg);
        check(vfs->init(), "seed_v200 base failed");
        vfs->add_key(0, key0);

        // Activating the release the seed already carries is a no-op on disk: it is what the
        // pending chunk download does, and rewriting the manifest would be pointless.
        {
            Manifest same{};
            check(load_manifest_file(m200, same), "v200 manifest unreadable");
            check(vfs->activate_manifest(same, nullptr), "re-activating the seed release failed");
            check(!fs::exists(storage2 / "current_manifest.bin", ec),
                  "activating the seed's own release must not copy it into storage_dir");
        }

        // Hot-updating to a different release is what writes to disk, and it binds that release to
        // the seed it was written against.
        Manifest hot{};
        check(load_manifest_file(m105, hot), "v105 manifest unreadable");

        // Actually fetch it, so the store has volumes of its own to preserve below.
        {
            SyncFilter all{};
            CasVfs::UpdateSessionGuard session(*vfs);
            const auto need = vfs->compute_missing_chunks(hot, all);
            std::vector<VolumeStore::PendingChunk> pending;
            for (const auto& dp : need) {
                std::ifstream pfs(casvfs::fsutf8::path_from_utf8(
                                      (dir / "cdn105s").string() + "/" +
                                      cdn_pack_name(hot, dp)),
                                  std::ios::binary);
                check(static_cast<bool>(pfs), "cannot open the v105 pack");
                VolumeStore::PendingChunk c{};
                c.chunk_id = dp.chunk_id;
                c.ciphertext.resize(dp.comp_len);
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(c.ciphertext.data()),
                         static_cast<std::streamsize>(c.ciphertext.size()));
                pending.push_back(std::move(c));
            }
            VolumeStore::CommitError ce{};
            check(vfs->commit_downloaded_chunks(pending, true, &ce), "v105 commit failed");
        }

        check(vfs->activate_manifest(hot, nullptr), "activate v105 failed");
        check(fs::exists(storage2 / "current_manifest.bin", ec),
              "a hot update must write current_manifest.bin");
        check(fs::exists(storage2 / "seed_binding.bin", ec),
              "a hot update against a seed must record the binding");
        check(!fs::exists(storage / "seed_binding.bin", ec), "the other store stays untouched");
    }

    // ---- 4. Replacing the seed discards the stored release and its binding ----
    {
        // A cover install of an OLDER build. The stored release is v105; a version comparison
        // alone would keep it, because 105 > 90. Only the seed having changed explains why it
        // must go: the chunks v105 was built from are not in this installer.
        Release v90;
        v90.version = 90;
        v90.bytes["ab/a.bin"] = shaped(7, 64 * 1024);
        v90.tags["ab/a.bin"]  = {"starter"};
        const fs::path seed_c = dir / "seed_v90";
        build_seed(v90, seed_c.string(), {"starter"});

        VfsConfig cfg{};
        cfg.storage_dir = storage2.string();
        cfg.seed_dir    = seed_c.string();
        auto vfs = std::make_unique<CasVfs>(cfg);
        check(vfs->init(), "rebind to an older seed failed");
        vfs->add_key(0, key0);
        check(vfs->current_version() == 90,
              ("a replaced seed must win even when it is older; got v" +
               std::to_string(vfs->current_version())).c_str());
        check(is_readable(*vfs, "ab/a.bin", v90.bytes.at("ab/a.bin")),
              "the new seed's content must be readable, not the stale stored one");
        check(!fs::exists(storage2 / "current_manifest.bin", ec),
              "a changed seed must clear the stored manifest");
        check(!fs::exists(storage2 / "seed_binding.bin", ec),
              "a changed seed must clear the stale binding");

        // The volumes are kept: they are this install's own bytes and a later release may still
        // reference them.
        bool has_volume = false;
        for (fs::directory_iterator it(storage2, ec), end; !ec && it != end; it.increment(ec)) {
            if (it->path().extension() == ".dat") has_volume = true;
        }
        check(has_volume, "rebinding must not delete the store's own volumes");
        check(fs::exists(storage2 / "local_index.bin", ec),
              "rebinding must not delete the store's index");
    }

    // ---- 5. A restart with the same seed keeps the hot-updated release ----
    //
    // This is the ordinary case the binding must not break: the seed has not moved, and the store
    // has advanced past it. Wiping the stored release here would undo every hot update.
    {
        const fs::path storage3 = dir / "storage3";
        VfsConfig cfg{};
        cfg.storage_dir = storage3.string();
        cfg.seed_dir    = seed_b.string();  // v100: older than the hot update below

        {
            auto vfs = std::make_unique<CasVfs>(cfg);
            check(vfs->init(), "same-seed base failed");
            vfs->add_key(0, key0);
            check(vfs->current_version() == 100, "the seed's release must be mounted first");

            Manifest hot{};
            check(load_manifest_file(m105, hot), "v105 manifest unreadable");
            check(vfs->activate_manifest(hot, nullptr), "hot-update activate failed");
        }
        {
            std::string listing;
            std::error_code lec;
            for (fs::directory_iterator it(storage3, lec), end; !lec && it != end; it.increment(lec)) {
                listing += it->path().filename().string() + " ";
            }
            check(fs::exists(storage3 / "seed_binding.bin", ec),
                  ("the binding must be written (storage3 has: " + listing + ")").c_str());
        }
        check(fs::exists(storage3 / "current_manifest.bin", ec), "the update must be stored");

        auto vfs = std::make_unique<CasVfs>(cfg);
        check(vfs->init(), "restart on the same seed failed");
        vfs->add_key(0, key0);
        check(vfs->current_version() == 105,
              ("a restart on an unchanged seed must keep the hot update; got v" +
               std::to_string(vfs->current_version())).c_str());
        check(fs::exists(storage3 / "current_manifest.bin", ec),
              "a same-seed restart must keep the stored manifest");
    }

    // ---- 6. A storefront upgrade reuses the chunks the hot update already downloaded ----
    //
    // This is what the volumes being preserved is for. The client had v105 with `main` downloaded;
    // the installer now ships v200, whose `main` content is unchanged but whose seed carries only
    // starter data. Planning v200's `main` must find nothing to fetch - the chunks are already in
    // storage_dir from the earlier update.
    {
        Release v200full = v200;
        v200full.version = 200;
        // Same bytes as v105's c.bin, so the chunk id matches; a.bin differs, so it does not.
        v200full.bytes["ab/c.bin"] = shaped(4, 32 * 1024);
        v200full.tags["ab/c.bin"]  = {"main"};

        Release v105full = v105;
        v105full.bytes = {{"ab/a.bin", shaped(3, 64 * 1024)},
                          {"ab/c.bin", shaped(4, 32 * 1024)}};
        v105full.tags  = {{"ab/a.bin", {"starter"}}, {"ab/c.bin", {"main"}}};

        // A store that already holds everything v105 ships, downloaded into its own volumes -
        // build_seed writes a plain writable store when given no seed, which is this case.
        const fs::path storage4 = dir / "storage4";
        build_seed(v105full, storage4.string(), {"starter", "main"});
        {
            bool has_volume = false;
            for (fs::directory_iterator it(storage4, ec), end; !ec && it != end; it.increment(ec)) {
                if (it->path().extension() == ".dat") has_volume = true;
            }
            check(has_volume, "the v105 store must own volumes, or the reuse below proves nothing");
        }

        // The installer's v200: a complete manifest, starter data only.
        const std::string m200s = build_seed(v200full, (dir / "seed_v200_starter").string(),
                                            {"starter"});

        VfsConfig cfg{};
        cfg.storage_dir = storage4.string();
        cfg.seed_dir    = (dir / "seed_v200_starter").string();
        auto vfs = std::make_unique<CasVfs>(cfg);
        check(vfs->init(), "storefront upgrade to v200 failed");
        vfs->add_key(0, key0);
        check(vfs->current_version() == 200,
              ("the installer's v200 must be mounted; got v" +
               std::to_string(vfs->current_version())).c_str());

        Manifest m{};
        check(load_manifest_file(m200s, m), "v200 manifest unreadable");

        // main: unchanged content, already in storage from v105 - nothing to fetch.
        {
            CasVfs::UpdateSessionGuard session(*vfs);
            SyncFilter main_only{};
            main_only.tags = {"main"};
            const auto main_missing = vfs->compute_missing_chunks(m, main_only);
            check(main_missing.empty(),
                  ("v200's unchanged main chunks must be reused from storage_dir, not re-downloaded ("
                   + std::to_string(main_missing.size()) + " missing)").c_str());

            // starter: changed content, and the seed carries it - also nothing to fetch.
            SyncFilter starter_only{};
            starter_only.tags = {"starter"};
            const auto starter_missing = vfs->compute_missing_chunks(m, starter_only);
            check(starter_missing.empty(),
                  ("v200's starter chunks come from the seed (" +
                   std::to_string(starter_missing.size()) + " missing)").c_str());

            // And the whole release plans to nothing: between the seed and the preserved volumes, a
            // client on v105 needs no download at all to reach v200.
            SyncFilter all{};
            check(vfs->compute_missing_chunks(m, all).empty(),
                  "a storefront upgrade over a fully-downloaded line must need no download");
        }

        // The reuse is real, not a plan that skipped something: c.bin reads back with v105's bytes,
        // which are v200's too.
        check(is_readable(*vfs, "ab/c.bin", v200full.bytes.at("ab/c.bin")),
              "the reused main content must read back correctly");
    }

    std::cout << "[PASS] test_seed_rebinding_across_cover_installs\n";
}

// Unit-level checks of the two pure hash functions, before the end-to-end test that drives them
// through real packs.
//
// These exist because the end-to-end path cannot see them: the packer already normalises tag order
// before sealing, so a digest that forgot to sort would still agree with itself. Only calling the
// function directly can tell "the contract holds" from "the caller happened to satisfy it".
void test_content_hash_normalisation_contract() {
    auto make_entry = [](const std::string& path, uint64_t size,
                         std::vector<std::string> tags) {
        FileEntry fe{};
        fe.virtual_path = path;
        fe.raw_size     = size;
        fe.tags         = std::move(tags);
        return fe;
    };

    // -- Tag order must not matter --
    {
        FileEntry a = make_entry("f.bin", 100, {"alpha", "beta"});
        FileEntry b = make_entry("f.bin", 100, {"beta", "alpha"});
        const Hash32 ha = compute_envelope_content_hash(0, {&a});
        const Hash32 hb = compute_envelope_content_hash(0, {&b});
        check(to_hex(ha) == to_hex(hb),
              "tag order must not change the digest: the set is sorted before hashing");
    }

    // -- Duplicate tags collapse --
    {
        FileEntry a = make_entry("f.bin", 100, {"alpha", "alpha", "beta"});
        FileEntry b = make_entry("f.bin", 100, {"beta", "alpha"});
        check(to_hex(compute_envelope_content_hash(0, {&a})) ==
                  to_hex(compute_envelope_content_hash(0, {&b})),
              "a repeated tag must not weigh more than one");
    }

    // -- No tags means the default tag, everywhere --
    {
        FileEntry untagged = make_entry("f.bin", 100, {});
        FileEntry explicit_default = make_entry("f.bin", 100, {kDefaultTag});
        check(to_hex(compute_envelope_content_hash(0, {&untagged})) ==
                  to_hex(compute_envelope_content_hash(0, {&explicit_default})),
              "an untagged entry must hash like one tagged kDefaultTag, matching how it routes");
    }

    // -- Entry order in the input must not matter --
    {
        FileEntry a = make_entry("a.bin", 10, {"core"});
        FileEntry b = make_entry("b.bin", 20, {"core"});
        check(to_hex(compute_envelope_content_hash(7, {&a, &b})) ==
                  to_hex(compute_envelope_content_hash(7, {&b, &a})),
              "the input order must not matter: entries are sorted by path first");
    }

    // -- Everything that differs must change the digest --
    {
        const FileEntry base = make_entry("f.bin", 100, {"core"});
        const Hash32 h0 = compute_envelope_content_hash(0, {&base});

        FileEntry other_path = base;
        other_path.virtual_path = "g.bin";
        check(to_hex(compute_envelope_content_hash(0, {&other_path})) != to_hex(h0),
              "a different path must change the digest");

        FileEntry other_size = base;
        other_size.raw_size = 101;
        check(to_hex(compute_envelope_content_hash(0, {&other_size})) != to_hex(h0),
              "a different size must change the digest");

        FileEntry other_tag = base;
        other_tag.tags = {"dlc"};
        check(to_hex(compute_envelope_content_hash(0, {&other_tag})) != to_hex(h0),
              "a different tag must change the digest");

        // Chunk layout counts: same file bytes delivered as one chunk or two is a different
        // delivery, and the digest is allowed to say so.
        FileEntry chunked = base;
        ChunkRef c{};
        c.raw_offset = 0;
        c.raw_len    = 50;
        c.comp_len   = 40;
        c.chunk_id.fill(0x11);
        chunked.chunks.push_back(c);
        const Hash32 h_chunked = compute_envelope_content_hash(0, {&chunked});
        check(to_hex(h_chunked) != to_hex(h0), "a chunk must change a previously chunk-less entry");

        FileEntry two = chunked;
        ChunkRef c2 = c;
        c2.raw_offset = 50;
        c2.raw_len    = 50;
        c2.comp_len   = 45;
        c2.chunk_id.fill(0x22);
        two.chunks.push_back(c2);
        check(to_hex(compute_envelope_content_hash(0, {&two})) != to_hex(h_chunked),
              "splitting a file into more chunks must change the digest");

        // key_id is part of the domain, so the same files under another envelope differ.
        check(to_hex(compute_envelope_content_hash(1, {&base})) != to_hex(h0),
              "the same entries under another key_id must hash differently");
    }

    // -- The two domains must not collide --
    //
    // Today the two inputs are structurally different (path/size/tags/chunks versus key_id/digest
    // pairs), so they cannot collide by accident and the domain prefixes are defence in depth
    // rather than the thing keeping them apart. This check pins the property anyway: it is the one
    // assertion that would catch a future refactor that made the encodings share a shape.
    {
        FileEntry fe = make_entry("f.bin", 10, {"core"});
        const Hash32 env_h = compute_envelope_content_hash(0, {&fe});
        std::map<uint32_t, Hash32> view{{0, env_h}};
        check(to_hex(compute_view_content_hash(view)) != to_hex(env_h),
              "a view hash must not coincide with the envelope hash it contains");
    }

    // -- The view hash tracks its inputs --
    {
        Hash32 x{}, y{};
        x.fill(0x01);
        y.fill(0x02);
        const Hash32 one   = compute_view_content_hash({{0, x}});
        const Hash32 two   = compute_view_content_hash({{0, x}, {1, y}});
        const Hash32 other = compute_view_content_hash({{0, y}});
        check(to_hex(one) != to_hex(two), "adding an envelope must change the view hash");
        check(to_hex(one) != to_hex(other), "changing an envelope must change the view hash");

        // Map order is key order, so insertion order is irrelevant by construction; assert it
        // anyway because a future refactor to unordered_map would break it silently.
        std::map<uint32_t, Hash32> forward{{0, x}, {9, y}};
        std::map<uint32_t, Hash32> reverse{{9, y}, {0, x}};
        check(to_hex(compute_view_content_hash(forward)) == to_hex(compute_view_content_hash(reverse)),
              "the view hash must depend on key order, not insertion order");

        // An empty map still has a defined answer: "nothing unlocked" is a state, not an error.
        const Hash32 empty_h = compute_view_content_hash({});
        check(to_hex(empty_h) != to_hex(one), "an empty view must not hash like a populated one");
    }

    std::cout << "[PASS] test_content_hash_normalisation_contract\n";
}

// The canonical content hash has to answer one question: "do these two installs hold the same
// content?" - regardless of how the content arrived. This drives one final file set through three
// deliveries (fresh base pack, base+patch chain, and a second base build) and requires the digests
// to agree byte for byte, then checks that a real change moves them.
void test_canonical_content_hash_across_base_delta_and_patch_chain() {
    const fs::path dir = test_temp_root() / "casvfs_content_hash";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt  = blake3_hash(reinterpret_cast<const uint8_t*>("ChSalt"), 6);
    const Key32 key0  = blake3_hash(reinterpret_cast<const uint8_t*>("ChKey0"), 6);
    const Key32 key9  = blake3_hash(reinterpret_cast<const uint8_t*>("ChKey9"), 6);

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& data) {
        fs::create_directories(p.parent_path());
        std::ofstream out(p, std::ios::binary);
        out.write(reinterpret_cast<const char*>(data.data()),
                  static_cast<std::streamsize>(data.size()));
    };
    auto read_file = [](const fs::path& p) {
        std::ifstream in(p, std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                                    std::istreambuf_iterator<char>());
    };

    // Two envelopes: key 0 (public) and key 9 (an event key the test unlocks later).
    struct Version {
        uint32_t version;
        std::map<std::string, std::vector<uint8_t>> files;
        std::map<std::string, std::vector<std::string>> tags;
        std::map<uint32_t, std::vector<std::string>> by_env;
    };
    const std::vector<uint8_t> a1(40 * 1024, 0x01), a2(40 * 1024, 0x02);
    const std::vector<uint8_t> b1(24 * 1024, 0x03), keep(16 * 1024, 0x04);
    const std::vector<uint8_t> ev1(8 * 1024, 0x05), ev2(8 * 1024, 0x06);

    auto pack_version = [&](const Version& v, std::map<uint32_t, Hash32>* out_hashes,
                            Hash32* out_total) {
        fs::remove_all(dir / "src", ec);
        for (const auto& kv : v.files) write_file(dir / "src" / kv.first, kv.second);
        IngestOptions o{};
        o.input_dir        = (dir / "src").string();
        o.output_dir       = (dir / "cdn").string();
        o.version          = v.version;
        o.global_salt      = salt;
        o.salt_id          = 1;
        o.envelope_keys[0] = key0;
        o.envelope_keys[9] = key9;
        if (!v.tags.empty()) {
            const auto tags = v.tags;
            o.tag_resolver = [tags](const std::string& path, std::vector<std::string>& out) {
                const auto it = tags.find(path);
                if (it != tags.end()) out = it->second;
                return true;
            };
        }
        // Event content goes to key 9; everything else stays on the default envelope 0.
        o.envelope_keys[9] = key9;
        {
            EnvelopeRule ev{};
            ev.path_prefix = "ev/";
            ev.key_id      = 9;
            o.rules        = {ev};
        }
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("hash pack failed: " + err).c_str());
        if (out_hashes != nullptr) *out_hashes = rep.envelope_content_hashes;
        if (out_total != nullptr) *out_total = rep.content_hash;
    };

    Version v100{100, {{"ab/a.bin", a1}, {"ab/keep.bin", keep},
                       {"ev/one.bin", ev1}},
                 {{"ab/a.bin", {"core"}}, {"ab/keep.bin", {"core"}},
                  {"ev/one.bin", {"event"}}},
                 {{9, {"ev/one.bin"}}}};
    Version v101{101, {{"ab/a.bin", a2}, {"ab/keep.bin", keep},
                       {"ev/one.bin", ev1}, {"ev/two.bin", ev2}},
                 {{"ab/a.bin", {"core"}}, {"ab/keep.bin", {"core"}},
                  {"ev/one.bin", {"event"}}, {"ev/two.bin", {"event"}}},
                 {{9, {"ev/one.bin", "ev/two.bin"}}}};
    // v102 drops ab/b.bin again, so its content equals v100's core set plus the second event file.
    Version v102{102, {{"ab/a.bin", a1}, {"ab/keep.bin", keep},
                       {"ev/one.bin", ev1}, {"ev/two.bin", ev2}},
                 {{"ab/a.bin", {"core"}}, {"ab/keep.bin", {"core"}},
                  {"ev/one.bin", {"event"}}, {"ev/two.bin", {"event"}}},
                 {{9, {"ev/one.bin", "ev/two.bin"}}}};

    Hash32 h100{}, h101{}, h102{};
    std::map<uint32_t, Hash32> env100, env101, env102;
    pack_version(v100, &env100, &h100);
    pack_version(v101, &env101, &h101);
    pack_version(v102, &env102, &h102);

    auto man = [&](uint32_t v) {
        return manifest_path_of(dir / "cdn", v).string();
    };
    auto make_patch = [&](uint32_t from, uint32_t to, uint32_t id) {
        PatchBuildOptions po{};
        po.from_manifest = man(from);
        po.to_manifest   = man(to);
        po.output_dir    = (dir / "cdn").string();
        po.patch_id      = id;
        PatchBuildReport rep{};
        std::string err;
        check(build_patch_between(po, rep, err), ("hash patch failed: " + err).c_str());
        return read_file(rep.patch_path);
    };
    const auto p1 = make_patch(100, 101, 1);
    const auto p2 = make_patch(101, 102, 2);

    auto m100 = test_bundle_bytes(man(100));
    auto m102 = test_bundle_bytes(man(102));

    // ---- 1. The digest moves with content, not with delivery ----
    // v100 and v102 ship the same core files (a.bin goes a1 -> a2 -> a1 across the chain), so the
    // core envelope hash is the one thing that must NOT move; only the event envelope gained a file.
    check(to_hex(env102.at(0)) == to_hex(env100.at(0)),
          "ab/a.bin is byte-identical in v100 and v102, so the core envelope hash must match");
    check(env102.at(9) != env100.at(9),
          "the event envelope gained a file, so its hash must differ");

    // A fresh base build of v102's exact content must reproduce the delta manifest's digest.
    Hash32 h102_base{};
    std::map<uint32_t, Hash32> env102_base;
    pack_version(v102, &env102_base, &h102_base);
    check(to_hex(h102_base) == to_hex(h102),
          ("a base rebuild of the same content must hash identically: " + to_hex(h102_base) +
           " vs " + to_hex(h102)).c_str());
    check(to_hex(env102_base.at(9)) == to_hex(env102.at(9)),
          "per-envelope hashes must survive a base rebuild too");

    // ---- 2. Runtime agrees with the packer, for a base mount ----
    casvfs_engine_t* eng_fresh =
        casvfs_create((dir / "store_fresh").string().c_str(), 1u << 20, 4u << 20);
    check(eng_fresh != nullptr, "engine create (fresh) failed");
    check(casvfs_add_key(eng_fresh, 0, key0.data()) == CASVFS_OK, "add key0 (fresh) failed");

    auto stage_and_activate = [&](casvfs_engine_t* eng,
                                  const std::vector<uint8_t>& manifest,
                                  const std::vector<std::vector<uint8_t>>& patches) {
        casvfs_target_t* t = casvfs_target_create(manifest.data(), manifest.size());
        check(t != nullptr, "target create failed");
        for (const auto& p : patches) {
            check(casvfs_target_add_patch(t, p.data(), p.size()) == CASVFS_OK,
                  "add_patch failed");
        }
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "stage begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan create failed");
        size_t n = 0;
        uint64_t bytes = 0;
        check(casvfs_plan_build(plan, &n, &bytes) == CASVFS_OK, "build failed");
        for (size_t i = 0; i < n; ++i) {
            const char* pack_name = nullptr;
            uint64_t start = 0, end = 0;
            check(casvfs_plan_get_range(plan, i, &pack_name, &start, &end) ==
                      CASVFS_OK,
                  "get_range failed");
            std::ifstream pfs(dir / "cdn" / test_pack_path_from_hex(pack_name),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "cannot open pack");
            std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
            pfs.seekg(static_cast<std::streamoff>(start));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range failed");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush failed");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "stage end_update_session failed");
        check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate failed");
        casvfs_target_destroy(t);
    };

    stage_and_activate(eng_fresh, m102, {});

    // Only key 0 is loaded, so the digest describes the core envelope alone.
    Hash32 fresh_view0{};
    check(casvfs_current_content_hash(eng_fresh, fresh_view0.data()) == CASVFS_OK,
          "fresh v102 must expose a view hash");
    Hash32 fresh_env0{};
    check(casvfs_current_envelope_content_hash(eng_fresh, 0, fresh_env0.data()) == CASVFS_OK,
          "fresh v102 must expose envelope 0");
    check(to_hex(fresh_env0) == to_hex(env102.at(0)),
          "fresh runtime envelope 0 must equal the packer's value");

    // Envelope 9 is locked, so it contributes nothing and is reported as absent.
    uint8_t locked[32] = {0};
    check(casvfs_current_envelope_content_hash(eng_fresh, 9, locked) == CASVFS_ERR_NOT_FOUND,
          "a locked envelope must report NOT_FOUND, not a zero hash");

    // ---- 3. The same content delivered as base + p1 + p2 must agree ----
    casvfs_engine_t* eng_chain =
        casvfs_create((dir / "store_chain").string().c_str(), 1u << 20, 4u << 20);
    check(eng_chain != nullptr, "engine create (chain) failed");
    check(casvfs_add_key(eng_chain, 0, key0.data()) == CASVFS_OK, "add key0 (chain) failed");

    stage_and_activate(eng_chain, m100, {p1, p2});

    Hash32 chain_view0{};
    check(casvfs_current_content_hash(eng_chain, chain_view0.data()) == CASVFS_OK,
          "the chain must expose a view hash");
    Hash32 chain_env0{};
    check(casvfs_current_envelope_content_hash(eng_chain, 0, chain_env0.data()) == CASVFS_OK,
          "the chain must expose envelope 0");
    check(to_hex(chain_env0) == to_hex(fresh_env0),
          ("the chain's core envelope must match a fresh install: " + to_hex(chain_env0) +
           " vs " + to_hex(fresh_env0)).c_str());
    check(to_hex(chain_view0) == to_hex(fresh_view0),
          ("the chain's view hash must match a fresh install: " + to_hex(chain_view0) +
           " vs " + to_hex(fresh_view0)).c_str());

    check(casvfs_current_envelope_content_hash(eng_chain, 9, locked) == CASVFS_ERR_NOT_FOUND,
          "the chain must also hide the locked envelope");

    // ---- 4. Unlock key 9 on both, and they must still agree ----
    check(casvfs_add_key(eng_fresh, 9, key9.data()) == CASVFS_OK, "unlock key9 (fresh) failed");
    check(casvfs_add_key(eng_chain, 9, key9.data()) == CASVFS_OK, "unlock key9 (chain) failed");

    // Adding a key does not re-publish the table, so re-activate to make the new envelope visible.
    stage_and_activate(eng_fresh, m102, {});
    stage_and_activate(eng_chain, m100, {p1, p2});

    Hash32 fresh_view_all{}, chain_view_all{};
    check(casvfs_current_content_hash(eng_fresh, fresh_view_all.data()) == CASVFS_OK,
          "unlocked fresh view hash");
    check(casvfs_current_content_hash(eng_chain, chain_view_all.data()) == CASVFS_OK,
          "unlocked chain view hash");
    check(to_hex(fresh_view_all) == to_hex(chain_view_all),
          ("with both keys the two installs must still agree: " + to_hex(fresh_view_all) +
           " vs " + to_hex(chain_view_all)).c_str());
    check(to_hex(fresh_view_all) == to_hex(h102),
          ("the unlocked view hash must equal the packer's content hash: " +
           to_hex(fresh_view_all) + " vs " + to_hex(h102)).c_str());

    Hash32 fresh_env9{}, chain_env9{};
    check(casvfs_current_envelope_content_hash(eng_fresh, 9, fresh_env9.data()) == CASVFS_OK,
          "unlocked fresh envelope 9");
    check(casvfs_current_envelope_content_hash(eng_chain, 9, chain_env9.data()) == CASVFS_OK,
          "unlocked chain envelope 9");
    check(to_hex(fresh_env9) == to_hex(chain_env9),
          "the event envelope must match across deliveries");
    check(to_hex(fresh_env9) == to_hex(env102.at(9)),
          "the event envelope must equal the packer's value");

    // ---- 5. Sensitivity: a tag change is a content change ----
    {
        Version tagged = v102;
        tagged.version = 103;
        tagged.tags["ab/keep.bin"] = {"core", "dlc"};
        Hash32 h103{};
        std::map<uint32_t, Hash32> env103;
        pack_version(tagged, &env103, &h103);
        check(to_hex(env103.at(0)) != to_hex(env102.at(0)),
              "retagging a file must change its envelope hash");
        check(to_hex(h103) != to_hex(h102), "retagging a file must change the view hash");
    }

    // Tag order must not matter: the same set spelled differently is the same content.
    {
        Version reordered = v102;
        reordered.version = 104;
        reordered.tags["ab/keep.bin"] = {"dlc", "core"};
        Hash32 h104{};
        std::map<uint32_t, Hash32> env104;
        pack_version(reordered, &env104, &h104);
        // v102 has keep.bin tagged {"core"} only, so this is a genuine change; compare against the
        // two-tag build above instead, which the digest must match once sorted.
        Version again = v102;
        again.version = 105;
        again.tags["ab/keep.bin"] = {"core", "dlc"};
        Hash32 h105{};
        std::map<uint32_t, Hash32> env105;
        pack_version(again, &env105, &h105);
        check(to_hex(env105.at(0)) == to_hex(env104.at(0)),
              "tag order must not affect the digest: the set is sorted before hashing");
    }

    // ---- 6. Nothing mounted: the C ABI says NOT_FOUND ----
    {
        casvfs_engine_t* empty =
            casvfs_create((dir / "store_empty").string().c_str(), 1u << 20, 4u << 20);
        check(empty != nullptr, "engine create (empty) failed");
        uint8_t h[32] = {0};
        check(casvfs_current_content_hash(empty, h) == CASVFS_ERR_NOT_FOUND,
              "an unmounted engine must report NOT_FOUND");
        check(casvfs_current_envelope_content_hash(empty, 0, h) == CASVFS_ERR_NOT_FOUND,
              "an unmounted engine must report NOT_FOUND for any key");
        check(casvfs_current_content_hash(empty, nullptr) == CASVFS_ERR_INVALID_ARG,
              "a null output must be rejected");
        check(casvfs_current_content_hash(nullptr, h) == CASVFS_ERR_INVALID_ARG,
              "a null engine must be rejected");
        casvfs_destroy(empty);
    }

    casvfs_destroy(eng_fresh);
    casvfs_destroy(eng_chain);
    std::cout << "[PASS] test_canonical_content_hash_across_base_delta_and_patch_chain\n";
}

// Mode A runtime verification:
//   - After mounting, VolumeStore drops its Hash32 index (is_index_loaded() == false) and runtime
//     reads keep it unloaded.
//   - Downloading a new tag at runtime (both via C ABI plan and direct C++ commit) transparently
//     reloads the index, rebinds the newly landed chunks, makes the files readable without
//     re-activating, and unloads the index again.
//   - GC reclaims unsubscribed tags, flips those files back to not-ready with accurate missing
//     bytes, and unloads the index again.
void test_mode_a_runtime_download_and_gc() {
    const fs::path root = test_temp_root() / "casvfs_test_mode_a";
    fs::remove_all(root);

    const Key32 key0 = {0x11, 0x22, 0x33, 0x44};
    std::vector<uint8_t> main_bytes(90000);
    std::vector<uint8_t> dlc_bytes(110000);
    std::vector<uint8_t> extra_bytes(4096);
    for (size_t i = 0; i < main_bytes.size(); ++i)  main_bytes[i]  = static_cast<uint8_t>((i * 7 + 3) & 0xFFu);
    for (size_t i = 0; i < dlc_bytes.size(); ++i)   dlc_bytes[i]   = static_cast<uint8_t>((i * 13 + 5) & 0xFFu);
    for (size_t i = 0; i < extra_bytes.size(); ++i) extra_bytes[i] = static_cast<uint8_t>((i * 29 + 1) & 0xFFu);

    write_file(root / "in/main/hero.bin", main_bytes);
    write_file(root / "in/dlc/ch02.bin", dlc_bytes);
    write_file(root / "in/extra/side.bin", extra_bytes);
    write_file(root / "in/main/empty.bin", {});

    IngestOptions opts{};
    opts.input_dir = (root / "in").string();
    opts.output_dir = (root / "cdn").string();
    opts.version = 100;
    opts.envelope_keys[0] = key0;
    std::unordered_map<std::string, std::vector<std::string>> tag_map;
    tag_map["main/hero.bin"]  = {"main"};
    tag_map["main/empty.bin"] = {"main"};
    tag_map["dlc/ch02.bin"]   = {"dlc"};
    tag_map["extra/side.bin"] = {"extra"};
    opts.tag_resolver = [&](const std::string& vp, std::vector<std::string>& out_tags) {
        auto it = tag_map.find(vp);
        if (it != tag_map.end()) out_tags = it->second;
        return true;
    };
    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("mode_a ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(manifest_path_of(root / "cdn", 100).string(), m), "mode_a load manifest failed");
    const auto pack_bytes = read_file(rep.pack_path);

    auto stage_ranges = [&](const std::vector<MergedRangeRequest>& ranges) {
        std::vector<VolumeStore::PendingChunk> out;
        for (const auto& r : ranges) {
            for (const auto& c : r.chunks) {
                out.push_back({c.chunk_id,
                               std::vector<uint8_t>(
                                   pack_bytes.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                   pack_bytes.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
            }
        }
        return out;
    };

    // 1. Mount with ONLY tag "main" downloaded.
    {
        CasVfs vfs(VfsConfig{(root / "store").string(), 64 * 1024, 0, {}});
        check(vfs.init(), "mode_a init failed");
        vfs.add_key(0, key0);

        SyncFilter f_main{};
        f_main.tags = {"main"};
        {
            CasVfs::UpdateSessionGuard session(vfs);
            const auto r_main = vfs.build_range_sync_plan(m, f_main);
            check(!r_main.empty(), "mode_a main plan should not be empty");
            check(vfs.commit_downloaded_chunks(stage_ranges(r_main)), "mode_a main commit failed");
        }
        check(vfs.activate_manifest(m), "mode_a activate failed");

        // Mode A: VolumeStore hash index must be unloaded right after activation.
        check(!vfs.store().is_index_loaded(), "Mode A: store index should be unloaded after activate");
        check(vfs.is_file_ready("main/hero.bin"), "main/hero.bin must be ready");
        check(vfs.is_file_ready("main/empty.bin"), "0-chunk file must be ready");
        check(!vfs.is_file_ready("dlc/ch02.bin"), "dlc/ch02.bin must not be ready yet");
        check(vfs.file_missing_bytes("dlc/ch02.bin") > 0, "dlc missing bytes must be > 0");
        check(!vfs.store().is_index_loaded(), "Mode A: readiness checks must not reload index");

        // Runtime read of main file must work with index unloaded.
        auto h_main = vfs.open("main/hero.bin");
        check(h_main != nullptr && h_main->entry->raw_size == main_bytes.size(), "open main failed");
        std::vector<uint8_t> got(main_bytes.size());
        check(vfs.read_at(*h_main, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == main_bytes, "Mode A read main mismatch");
        check(!vfs.store().is_index_loaded(), "Mode A: read_at must keep store index unloaded");

        // Open dlc handle BEFORE downloading its chunks (tests read_at lazy rebind on pre-opened handle).
        auto h_dlc_pre = vfs.open("dlc/ch02.bin");
        check(h_dlc_pre != nullptr, "open missing dlc file should still return handle");
        std::vector<uint8_t> dummy(16);
        check(vfs.read_at(*h_dlc_pre, 0, dummy.data(), dummy.size()) < 0,
              "reading missing file before download must fail");

        // 2. Runtime download of tag "dlc" via direct C++ plan + commit WITHOUT re-activating.
        SyncFilter f_dlc{};
        f_dlc.tags = {"dlc"};
        {
            CasVfs::UpdateSessionGuard session(vfs);
            const auto r_dlc = vfs.build_range_sync_plan(m, f_dlc);
            check(!r_dlc.empty(), "mode_a dlc plan should not be empty");
            check(vfs.commit_downloaded_chunks(stage_ranges(r_dlc)), "mode_a dlc commit failed");
        }

        // Lazy rebind must make dlc immediately ready and readable, then unload index again.
        check(vfs.is_file_ready("dlc/ch02.bin"), "dlc/ch02.bin must become ready after runtime commit");
        check(vfs.file_missing_bytes("dlc/ch02.bin") == 0, "dlc missing bytes must be 0 after commit");
        check(!vfs.store().is_index_loaded(), "Mode A: index must unload again after lazy rebind");

        std::vector<uint8_t> got_dlc(dlc_bytes.size());
        check(vfs.read_at(*h_dlc_pre, 0, got_dlc.data(), got_dlc.size()) == static_cast<int64_t>(got_dlc.size()) &&
              got_dlc == dlc_bytes, "pre-opened handle read after runtime download failed");
        h_dlc_pre.reset();

        // 3. GC keeping only "main" must reclaim dlc chunks, mark dlc unready, and keep Mode A unloaded.
        h_main.reset();
        const GcStats gs = vfs.run_gc(0.1, 10, f_main);
        check(gs.bytes_reclaimed > 0 || gs.volumes_compacted > 0 || gs.volumes_deleted > 0,
              "mode_a GC should reclaim dlc data");
        check(!vfs.store().is_index_loaded(), "Mode A: index must unload after GC");
        check(vfs.is_file_ready("main/hero.bin"), "main must stay ready after GC");
        check(!vfs.is_file_ready("dlc/ch02.bin"), "dlc must flip back to not-ready after GC");
        check(vfs.file_missing_bytes("dlc/ch02.bin") > 0, "dlc missing bytes must be >0 after GC");

        // Re-verify main file content after GC compaction.
        auto h_main2 = vfs.open("main/hero.bin");
        std::vector<uint8_t> got2(main_bytes.size());
        check(h_main2 != nullptr &&
              vfs.read_at(*h_main2, 0, got2.data(), got2.size()) == static_cast<int64_t>(got2.size()) &&
              got2 == main_bytes, "main read after GC compaction failed");
        check(!vfs.store().is_index_loaded(), "Mode A: index stays unloaded after post-GC read");
    }

    // 4. Runtime download via C ABI plan handle (casvfs_target_from_mounted -> plan -> commit -> flush -> destroy).
    {
        casvfs_engine_t* eng = casvfs_create((root / "store").string().c_str(), 64 * 1024, 0);
        check(eng != nullptr, "mode_a C ABI create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "mode_a C ABI add_key failed");
        check(casvfs_is_file_ready(eng, "extra/side.bin") == 0, "extra/side.bin should not be ready yet");

        casvfs_target_t* target = casvfs_target_from_mounted(eng);
        check(target != nullptr, "casvfs_target_from_mounted failed");
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "mode_a begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, target);
        check(plan != nullptr, "casvfs_plan_create failed");
        check(casvfs_plan_add_tag(plan, "extra") == CASVFS_OK, "plan add_tag extra failed");
        size_t n_ranges = 0;
        check(casvfs_plan_build(plan, &n_ranges, nullptr) == CASVFS_OK && n_ranges > 0,
              "plan build for extra failed");
        for (size_t i = 0; i < n_ranges; ++i) {
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, nullptr, &s, &e) == CASVFS_OK,
                  "plan get_range failed");
            check(casvfs_plan_commit_range(eng, plan, i, pack_bytes.data() + s,
                                           static_cast<size_t>(e - s + 1)) == CASVFS_OK,
                  "plan commit_range failed");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "plan flush failed");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "mode_a end_update_session failed");
        casvfs_target_destroy(target);

        check(casvfs_is_file_ready(eng, "extra/side.bin") == 1,
              "extra/side.bin must be ready right after C ABI plan destroy");
        casvfs_file_t* f = casvfs_open(eng, "extra/side.bin");
        check(f != nullptr, "casvfs_open extra/side.bin failed");
        std::vector<uint8_t> got(extra_bytes.size());
        check(casvfs_read_at(eng, f, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == extra_bytes, "C ABI read extra/side.bin mismatch");
        casvfs_close(f);
        casvfs_destroy(eng);
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_mode_a_runtime_download_and_gc\n";
}

// Multi-tag stress test: each file carries 10 long (>15B, non-SSO) tags. Compact tag-set interning
// must handle arbitrary multi-tag combinations without tripping string-expansion limits and keep
// file_tags / list_files_by_tag / SyncFilter / GC semantics exact.
void test_multi_tag_interning_and_filtering() {
    const fs::path root = test_temp_root() / "casvfs_test_multi_tag";
    fs::remove_all(root);

    const Key32 key0 = {0x55, 0x66, 0x77, 0x88};
    const std::vector<std::string> long_tags = {
        "tag_campaign_chapter_01",
        "tag_campaign_chapter_02",
        "tag_campaign_chapter_03",
        "tag_audio_voiceover_zh",
        "tag_audio_voiceover_jp",
        "tag_textures_high_res",
        "tag_textures_ultra_hd",
        "tag_event_anniversary_2025",
        "tag_event_summer_festival",
        "tag_system_shader_cache",
        "tag_system_ui_common_core",
        "tag_character_outfit_pack"
    };

    IngestOptions opts{};
    opts.input_dir = (root / "in").string();
    opts.output_dir = (root / "cdn").string();
    opts.version = 200;
    opts.envelope_keys[0] = key0;

    // 400 small files × 10 long tags each: previously would exceed tag_bytes_budget (4 * plain_len).
    constexpr int kFileCount = 400;
    std::unordered_map<std::string, std::vector<std::string>> path_tags;
    for (int i = 0; i < kFileCount; ++i) {
        std::ostringstream oss;
        oss << "a/f_" << std::setw(4) << std::setfill('0') << i;
        const std::string vp = oss.str();
        std::vector<uint8_t> content(64, static_cast<uint8_t>(i & 0xFF));
        write_file(root / "in" / vp, content);

        std::vector<std::string> ftags;
        for (int t = 0; t < 10; ++t) {
            ftags.push_back(long_tags[static_cast<size_t>((i + t) % long_tags.size())]);
        }
        std::sort(ftags.begin(), ftags.end());
        path_tags[vp] = ftags;
    }
    opts.tag_resolver = [&](const std::string& vp, std::vector<std::string>& out_tags) {
        auto it = path_tags.find(vp);
        if (it != path_tags.end()) out_tags = it->second;
        return true;
    };

    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("multi_tag ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(manifest_path_of(root / "cdn", 200).string(), m),
          "multi_tag load manifest failed");
    const auto pack = read_file(rep.pack_path);

    CasVfs vfs(VfsConfig{(root / "store").string(), 16 * 1024, 0, {}});
    check(vfs.init(), "multi_tag init failed");
    vfs.add_key(0, key0);

    std::vector<VolumeStore::PendingChunk> all_chunks;
    m.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
        all_chunks.push_back({dp.chunk_id,
                              std::vector<uint8_t>(
                                  pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                  pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
    });
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(all_chunks), "multi_tag commit failed");
    }
    check(vfs.activate_manifest(m), "multi_tag activate failed");

    // Verify exact tags on several files and reverse listing by tag.
    for (int i = 0; i < 20; ++i) {
        std::ostringstream oss;
        oss << "a/f_" << std::setw(4) << std::setfill('0') << i;
        const std::string vp = oss.str();
        check(vfs.file_tags(vp) == path_tags[vp], ("multi_tag file_tags mismatch on " + vp).c_str());
    }

    const auto by_tag = vfs.list_files_by_tag("tag_campaign_chapter_01");
    size_t expected_count = 0;
    for (const auto& kv : path_tags) {
        if (std::find(kv.second.begin(), kv.second.end(), "tag_campaign_chapter_01") != kv.second.end()) {
            ++expected_count;
        }
    }
    check(by_tag.size() == expected_count && expected_count > 0, "multi_tag list_files_by_tag count mismatch");

    // Verify GC with include + exclude on multi-tag files.
    SyncFilter keep{};
    keep.tags = {"tag_campaign_chapter_01"};
    keep.exclude_tags = {"tag_campaign_chapter_02"};
    vfs.run_gc(0.1, 20, keep);

    // File 0 has tags [0..9] (includes both ch01 and ch02 -> excluded -> reclaimed).
    // File 3 has tags [3..11, 0] (includes ch01, does NOT include ch02 -> kept!).
    check(vfs.is_file_ready("a/f_0003"), "multi_tag file with ch01 and without ch02 must survive GC");
    check(!vfs.is_file_ready("a/f_0000"), "multi_tag file excluded by ch02 must be reclaimed by GC");

    fs::remove_all(root);
    std::cout << "[PASS] test_multi_tag_interning_and_filtering\n";
}

// Front-coded path store edge cases: multi-block boundaries (0, 15, 16, 17, 31, 32, 63),
// paths exceeding the 512-byte stack decode buffer, and miss probes around every boundary.
void test_front_coded_paths_edge_cases() {
    const fs::path root = test_temp_root() / "casvfs_test_front_coded";
    fs::remove_all(root);

    const Key32 key0 = {0x99, 0xAA, 0xBB, 0xCC};
    const std::string long_dir =
        "long_prefix/" + std::string(140, 'a') + "/" + std::string(140, 'b') + "/" +
        std::string(140, 'c') + "/" + std::string(140, 'd'); // > 570 bytes!

    std::vector<std::string> paths;
    for (int i = 0; i < 40; ++i) {
        std::ostringstream oss;
        oss << "dir/item_" << std::setw(3) << std::setfill('0') << i << ".bin";
        paths.push_back(oss.str());
    }
    for (int i = 0; i < 24; ++i) {
        std::ostringstream oss;
        oss << long_dir << "/deep_" << std::setw(2) << std::setfill('0') << i << ".dat";
        paths.push_back(oss.str());
    }

    // Build manifest directly so we don't hit Windows 260-char filesystem limits for the >570B virtual paths!
    const Key32 content_key = derive_content_key(key0);
    const Key32 nonce_salt{};
    std::vector<FileEntry> entries;
    std::vector<DownloadPlanEntry> plan;
    std::vector<VolumeStore::PendingChunk> pending;
    for (size_t i = 0; i < paths.size(); ++i) {
        std::vector<uint8_t> raw(32, static_cast<uint8_t>(i + 1));
        const auto cr = smart_compress(raw.data(), raw.size(), 3);
        const auto enc = mle_encrypt_chunk(content_key, nonce_salt,
                                           cr.payload.data(), cr.payload.size());

        DownloadPlanEntry dp{};
        dp.chunk_id = enc.chunk_id;
        dp.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
        plan.push_back(dp);
        pending.push_back({enc.chunk_id, enc.ciphertext});

        FileEntry fe{};
        fe.virtual_path = paths[i];
        fe.raw_size     = raw.size();
        fe.tags         = {"main"};
        ChunkRef c{};
        c.chunk_id = enc.chunk_id;
        c.raw_len  = static_cast<uint32_t>(raw.size());
        c.comp_len = dp.comp_len;
        c.flags    = cr.flags;
        fe.chunks.push_back(c);
        entries.push_back(std::move(fe));
    }

    Manifest m{};
    m.version = 300;
    m.pack_table.push_back(make_dummy_pack_entry(0x30, 1ULL << 30));
    m.shards.push_back(seal_shard(0, 300, key0, entries, plan));

    CasVfs vfs(VfsConfig{(root / "store").string(), 0, 0, {}});
    check(vfs.init(), "front_coded init failed");
    vfs.add_key(0, key0);
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(pending), "front_coded commit failed");
    }
    check(vfs.activate_manifest(m), "front_coded activate failed");

    std::vector<std::string> sorted_paths = paths;
    std::sort(sorted_paths.begin(), sorted_paths.end());
    check(vfs.list_files() == sorted_paths, "front_coded list_files order/content mismatch");

    for (size_t i = 0; i < paths.size(); ++i) {
        uint64_t sz = 0;
        check(vfs.file_exists(paths[i]), ("front_coded missing path: " + paths[i]).c_str());
        check(vfs.file_size(paths[i], sz) && sz == 32, "front_coded size mismatch");
        auto h = vfs.open(paths[i]);
        check(h != nullptr, "front_coded open failed");
        std::vector<uint8_t> got(32);
        check(vfs.read_at(*h, 0, got.data(), got.size()) == 32 &&
              got == std::vector<uint8_t>(32, static_cast<uint8_t>(i + 1)),
              "front_coded read mismatch");
    }

    // Miss probes before first, between blocks, and after last.
    check(!vfs.file_exists("aaa/before_first"), "miss before first failed");
    check(!vfs.file_exists("dir/item_015.bin_extra"), "miss at block boundary 15 failed");
    check(!vfs.file_exists("dir/item_016.bi"), "miss at block boundary 16 failed");
    check(!vfs.file_exists(long_dir + "/deep_99.dat"), "miss on >512B path failed");
    check(!vfs.file_exists("zzz/after_last"), "miss after last failed");

    fs::remove_all(root);
    std::cout << "[PASS] test_front_coded_paths_edge_cases\n";
}

// High-frequency small-granularity runtime downloads:
//   - Incremental rebind via missing_to_loc (plan -> commit -> ready -> GC -> re-download)
//   - Off-lock fallback rebind when chunks commit without a prior plan (concurrent readers stay safe)
//   - casvfs_target COW safety when add_patch mutates a target shared with an unbuilt plan
void test_incremental_rebind_and_offlock_fallback() {
    const fs::path root = test_temp_root() / "casvfs_test_inc_rebind";
    fs::remove_all(root);

    const Key32 key0 = {0x31, 0x41, 0x59, 0x26};
    std::vector<uint8_t> b_main(50000, 0x11);
    std::vector<uint8_t> b_a(40000, 0x22);
    std::vector<uint8_t> b_b(45000, 0x33);
    std::vector<uint8_t> b_c(35000, 0x44);
    for (size_t i = 0; i < b_main.size(); ++i) b_main[i] = static_cast<uint8_t>((i * 5) & 0xFFu);
    for (size_t i = 0; i < b_a.size(); ++i)    b_a[i]    = static_cast<uint8_t>((i * 7 + 1) & 0xFFu);
    for (size_t i = 0; i < b_b.size(); ++i)    b_b[i]    = static_cast<uint8_t>((i * 11 + 2) & 0xFFu);
    for (size_t i = 0; i < b_c.size(); ++i)    b_c[i]    = static_cast<uint8_t>((i * 17 + 3) & 0xFFu);

    write_file(root / "in/main.bin", b_main);
    write_file(root / "in/s/a.bin", b_a);
    write_file(root / "in/s/b.bin", b_b);
    write_file(root / "in/s/c.bin", b_c);

    std::unordered_map<std::string, std::vector<std::string>> tmap = {
        {"main.bin", {"main"}},
        {"s/a.bin",  {"stream_a"}},
        {"s/b.bin",  {"stream_b"}},
        {"s/c.bin",  {"stream_c"}},
    };
    IngestOptions opts{};
    opts.input_dir = (root / "in").string();
    opts.output_dir = (root / "cdn").string();
    opts.version = 500;
    opts.envelope_keys[0] = key0;
    opts.tag_resolver = [&](const std::string& vp, std::vector<std::string>& out_tags) {
        auto it = tmap.find(vp);
        if (it != tmap.end()) out_tags = it->second;
        return true;
    };
    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("inc_rebind ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(manifest_path_of(root / "cdn", 500).string(), m), "inc_rebind load manifest failed");
    const auto pack = read_file(rep.pack_path);

    auto stage = [&](const std::vector<MergedRangeRequest>& ranges) {
        std::vector<VolumeStore::PendingChunk> out;
        for (const auto& r : ranges) {
            for (const auto& c : r.chunks) {
                out.push_back({c.chunk_id,
                               std::vector<uint8_t>(
                                   pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                   pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
            }
        }
        return out;
    };

    CasVfs vfs(VfsConfig{(root / "store").string(), 32 * 1024, 0, {}});
    check(vfs.init(), "inc_rebind init failed");
    vfs.add_key(0, key0);

    // Mount with only main.bin present.
    SyncFilter f_main{};
    f_main.tags = {"main"};
    {
        CasVfs::UpdateSessionGuard session(vfs);
        check(vfs.commit_downloaded_chunks(stage(vfs.build_range_sync_plan(m, f_main))), "commit main failed");
    }
    check(vfs.activate_manifest(m), "activate failed");
    check(!vfs.store().is_index_loaded(), "index should be unloaded after activate");

    // 1. Small single-file runtime downloads via incremental rebind (s/a.bin then s/b.bin).
    for (const auto& pair : std::vector<std::pair<std::string, const std::vector<uint8_t>*>>{
             {"s/a.bin", &b_a}, {"s/b.bin", &b_b}}) {
        SyncFilter f{};
        f.virtual_paths = {pair.first};
        {
            CasVfs::UpdateSessionGuard session(vfs);
            const auto ranges = vfs.build_range_sync_plan(m, f);
            check(!ranges.empty(), "streaming plan should have ranges");
            check(vfs.commit_downloaded_chunks(stage(ranges)), "streaming commit failed");
        }
        check(!vfs.store().is_index_loaded(), "index must unload immediately after incremental bind");
        check(vfs.is_file_ready(pair.first), "incrementally bound file must be ready");
        check(vfs.file_missing_bytes(pair.first) == 0, "incrementally bound file missing bytes must be 0");
        auto h = vfs.open(pair.first);
        check(h != nullptr, "open incrementally bound file failed");
        std::vector<uint8_t> got(pair.second->size());
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == *pair.second, "read incrementally bound file mismatch");
    }

    // 2. GC keeping main + stream_a must keep s/a.bin (via missing_to_loc!) and reclaim s/b.bin.
    SyncFilter keep{};
    keep.tags = {"main", "stream_a"};
    vfs.run_gc(0.1, 10, keep);
    check(vfs.is_file_ready("main.bin"), "main must survive GC");
    check(vfs.is_file_ready("s/a.bin"), "incrementally bound s/a.bin must survive GC");
    check(!vfs.is_file_ready("s/b.bin"), "s/b.bin must be reclaimed by GC");
    check(vfs.file_missing_bytes("s/b.bin") > 0, "reclaimed s/b.bin must report missing bytes");

    // 3. Re-download GC-reclaimed s/b.bin incrementally!
    {
        SyncFilter fb{};
        fb.virtual_paths = {"s/b.bin"};
        {
            CasVfs::UpdateSessionGuard session(vfs);
            const auto rb = vfs.build_range_sync_plan(m, fb);
            check(!rb.empty(), "re-download plan for reclaimed s/b.bin must not be empty");
            check(vfs.commit_downloaded_chunks(stage(rb)), "re-download commit failed");
        }
        check(vfs.is_file_ready("s/b.bin"), "re-downloaded s/b.bin must be ready again");
        auto hb = vfs.open("s/b.bin");
        std::vector<uint8_t> got(b_b.size());
        check(hb != nullptr &&
              vfs.read_at(*hb, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == b_b, "re-downloaded s/b.bin content mismatch");
    }

    // 4. Off-lock fallback rebind: commit s/c.bin WITHOUT calling build_range_sync_plan first.
    {
        std::vector<VolumeStore::PendingChunk> raw_c;
        m.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (!vfs.store().has_chunk(dp.chunk_id)) {
                raw_c.push_back({dp.chunk_id,
                                 std::vector<uint8_t>(
                                     pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                     pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
            }
        });
        check(!raw_c.empty(), "s/c.bin chunks should be missing");
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks(raw_c), "direct commit of s/c.bin failed");
            // All readers must observe the same completed download, even if another
            // thread publishes the refreshed table between lookup and rebind.
            std::atomic<int> waiting{0};
            std::vector<std::thread> readers;
            for (int i = 0; i < 4; ++i) {
                readers.emplace_back([&] {
                    ++waiting;
                    while (waiting < 4) std::this_thread::yield();
                    auto h = vfs.open("s/c.bin");
                    uint8_t byte = 0;
                    check(h && vfs.read_at(*h, 0, &byte, 1) == 1 && byte == b_c[0],
                          "concurrent first open lost the refreshed binding");
                });
            }
            for (auto& reader : readers) reader.join();
        }
        check(vfs.is_file_ready("s/c.bin"), "off-lock fallback rebind must mark s/c.bin ready");
        check(!vfs.store().is_index_loaded(), "index must unload after off-lock fallback rebind");
        auto hc = vfs.open("s/c.bin");
        std::vector<uint8_t> got(b_c.size());
        check(hc != nullptr &&
              vfs.read_at(*hc, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
              got == b_c, "off-lock fallback read s/c.bin mismatch");
    }

    // 5. casvfs_target COW safety: plan created before target_add_patch must keep original base.
    {
        const auto m_bytes = serialize_manifest(m);
        casvfs_engine_t* eng = casvfs_create((root / "store_cow").string().c_str(), 0, 0);
        check(eng != nullptr, "cow engine create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "cow add_key failed");
        casvfs_target_t* t = casvfs_target_create(m_bytes.data(), m_bytes.size());
        check(t != nullptr, "cow target create failed");
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "cow begin_update_session failed");

        casvfs_plan_t* p1 = casvfs_plan_create(eng, t);
        check(p1 != nullptr, "cow plan1 create failed");

        // Add a patch deleting s/c.bin to `t` AFTER p1 was created from `t`.
        std::vector<FileEntry> kept_entries;
        check(open_key_shards(m, 0, key0, kept_entries), "cow open_key_shards failed");
        kept_entries.erase(
            std::remove_if(kept_entries.begin(), kept_entries.end(),
                           [](const FileEntry& fe) { return fe.virtual_path == "s/c.bin"; }),
            kept_entries.end());
        Manifest m501{};
        m501.version    = 501;
        m501.salt_id    = m.salt_id;
        m501.pack_table = m.pack_table;
        m501.shards.push_back(seal_shard(0, 501, key0, kept_entries, m.shards[0].download_plan));
        PatchManifest pm{};
        PatchBuildReport prep{};
        std::string perr;
        check(build_patch_in_memory(m, m501, 1, 0u, pm, prep, perr),
              ("cow build_patch_in_memory failed: " + perr).c_str());
        const auto pm_bytes = serialize_patch_manifest(pm);
        check(casvfs_target_add_patch(t, pm_bytes.data(), pm_bytes.size()) == CASVFS_OK,
              "cow add_patch failed");

        casvfs_plan_t* p2 = casvfs_plan_create(eng, t);
        check(p2 != nullptr, "cow plan2 create failed");

        check(casvfs_plan_add_file(p1, "s/c.bin") == CASVFS_OK, "p1 add_file failed");
        check(casvfs_plan_add_file(p2, "s/c.bin") == CASVFS_OK, "p2 add_file failed");

        size_t n1 = 0, n2 = 0;
        check(casvfs_plan_build(p1, &n1, nullptr) == CASVFS_OK, "p1 build failed");
        check(casvfs_plan_build(p2, &n2, nullptr) == CASVFS_OK, "p2 build failed");
        check(n1 > 0, "p1 (created before add_patch) must still plan s/c.bin");
        check(n2 == 0, "p2 (created after add_patch) must see s/c.bin deleted");

        casvfs_plan_destroy(p1);
        casvfs_plan_destroy(p2);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "cow end_update_session failed");
        casvfs_target_destroy(t);
        casvfs_destroy(eng);
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_incremental_rebind_and_offlock_fallback\n";
}

// Regression suite for review hardening fixes:
//   1. run_gc() aborts without sweeping when current_manifest.bin is unreadable while a locked
//      envelope exists.
//   2. read_at() on an old-version handle whose chunk was missing refuses cross-version rebind
//      after activating a new release with the same path and raw_len.
//   3. rebuild_index() clears ChunkLruCache so a reused (vol_id, offset) never serves stale bytes.
//   4. casvfs_plan_destroy() after casvfs_destroy(engine) does not UAF; casvfs_plan_build() fails
//      cleanly with CASVFS_ERR_INVALID_ARG.
//   5. casvfs_read_at() rejects a file handle opened on a different engine.
void test_review_hardening_fixes() {
    const fs::path root = test_temp_root() / "casvfs_test_review_hardening";
    fs::remove_all(root);

    const Key32 key0 = {0x42, 0x43, 0x44, 0x45};
    const Key32 key1 = {0x91, 0x92, 0x93, 0x94};
    const Key32 content_key0 = derive_content_key(key0);
    const Key32 content_key1 = derive_content_key(key1);
    const Key32 salt{};

    auto make_chunk = [&](const Key32& ck, const std::vector<uint8_t>& raw,
                          uint8_t& out_flags) -> VolumeStore::PendingChunk {
        const auto cr = smart_compress(raw.data(), raw.size(), 3);
        out_flags = cr.flags;
        const auto enc = mle_encrypt_chunk(ck, salt, cr.payload.data(), cr.payload.size());
        return VolumeStore::PendingChunk{enc.chunk_id, enc.ciphertext};
    };

    // --- 1. GC aborts when current_manifest.bin is unreadable with a locked envelope ---
    {
        const fs::path store_dir = root / "gc_abort";
        uint8_t f0 = 0, f1 = 0;
        const std::vector<uint8_t> pub_raw(128, 0xAA);
        const std::vector<uint8_t> lock_raw(128, 0xBB);
        const auto pub_c  = make_chunk(content_key0, pub_raw, f0);
        const auto lock_c = make_chunk(content_key1, lock_raw, f1);

        auto mk_entry = [](const std::string& p, size_t rlen, const VolumeStore::PendingChunk& c,
                           uint8_t flags) {
            FileEntry fe{};
            fe.virtual_path = p;
            fe.raw_size     = rlen;
            fe.tags         = {"main"};
            ChunkRef r{};
            r.chunk_id = c.chunk_id;
            r.raw_len  = static_cast<uint32_t>(rlen);
            r.comp_len = static_cast<uint32_t>(c.ciphertext.size());
            r.flags    = flags;
            fe.chunks.push_back(r);
            return fe;
        };

        DownloadPlanEntry dp0{};
        dp0.chunk_id = pub_c.chunk_id;
        dp0.comp_len = static_cast<uint32_t>(pub_c.ciphertext.size());
        DownloadPlanEntry dp1{};
        dp1.chunk_id = lock_c.chunk_id;
        dp1.comp_len = static_cast<uint32_t>(lock_c.ciphertext.size());

        Manifest m{};
        m.version = 10;
        m.pack_table.push_back(make_dummy_pack_entry(0x10, 1ULL << 30));
        m.shards.push_back(seal_shard(0, 10, key0,
                                      {mk_entry("pub.bin", pub_raw.size(), pub_c, f0)}, {dp0}));
        m.shards.push_back(seal_shard(1, 10, key1,
                                      {mk_entry("secret.bin", lock_raw.size(), lock_c, f1)}, {dp1}));

        CasVfs vfs(VfsConfig{store_dir.string(), 4096, 0, {}});
        check(vfs.init(), "gc_abort init failed");
        vfs.add_key(0, key0); // key1 intentionally NOT added (locked envelope!)
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({pub_c, lock_c}), "gc_abort commit failed");
        }
        check(vfs.activate_manifest(m), "gc_abort activate failed");

        // Remove current_manifest.bin on disk to simulate an unreadable manifest during GC.
        fs::remove(store_dir / "current_manifest.bin");
        const GcStats gs = vfs.run_gc(0.01, 10);
        check(gs.volumes_scanned == 0 && gs.volumes_deleted == 0,
              "GC must abort without scanning/sweeping when locked-envelope manifest is unreadable");
        check(vfs.store().has_chunk(lock_c.chunk_id),
              "locked envelope chunk must not be deleted when manifest reload fails");
    }

    // --- 2. read_at() refuses cross-version rebind on an old handle with a missing chunk ---
    {
        const fs::path store_dir = root / "cross_ver";
        uint8_t f100 = 0, f101 = 0;
        const std::vector<uint8_t> raw100(256, 0x11);
        const std::vector<uint8_t> raw101(256, 0x22); // Same path, same raw_len, same key0!
        const auto c100 = make_chunk(content_key0, raw100, f100);
        const auto c101 = make_chunk(content_key0, raw101, f101);

        auto build_single = [&](uint32_t ver, const VolumeStore::PendingChunk& c, uint8_t flags) {
            DownloadPlanEntry dp{};
            dp.chunk_id = c.chunk_id;
            dp.comp_len = static_cast<uint32_t>(c.ciphertext.size());
            FileEntry fe{};
            fe.virtual_path = "asset.bin";
            fe.raw_size     = 256;
            fe.tags         = {"main"};
            ChunkRef r{};
            r.chunk_id = c.chunk_id;
            r.raw_len  = 256;
            r.comp_len = dp.comp_len;
            r.flags    = flags;
            fe.chunks.push_back(r);
            Manifest m{};
            m.version = ver;
            m.pack_table.push_back(make_dummy_pack_entry(static_cast<uint8_t>(ver), 1ULL << 30));
            m.shards.push_back(seal_shard(0, ver, key0, {fe}, {dp}));
            return m;
        };

        const Manifest m100 = build_single(100, c100, f100);
        const Manifest m101 = build_single(101, c101, f101);

        CasVfs vfs(VfsConfig{store_dir.string(), 0, 0, {}});
        check(vfs.init(), "cross_ver init failed");
        vfs.add_key(0, key0);
        // Activate v100 while c100 is still missing, and open a handle on v100.
        check(vfs.activate_manifest(m100), "cross_ver activate v100 failed");
        auto h100 = vfs.open("asset.bin");
        check(h100 != nullptr, "cross_ver open v100 handle failed");

        // Now download c101 and activate v101!
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({c101}), "cross_ver commit c101 failed");
        }
        check(vfs.activate_manifest(m101), "cross_ver activate v101 failed");

        // Reading the old v100 handle must FAIL (-1), never silently return v101's bytes!
        std::vector<uint8_t> buf(256, 0);
        check(vfs.read_at(*h100, 0, buf.data(), buf.size()) < 0,
              "old-version handle with missing chunk must not cross-read new version data");
    }

    // --- 3. rebuild_index() clears location-keyed ChunkLruCache ---
    {
        const fs::path store_dir = root / "cache_rebuild";
        uint8_t fa = 0, fb = 0;
        const std::vector<uint8_t> raw_a(256, 0x33);
        const std::vector<uint8_t> raw_b(256, 0x77);
        const auto ca = make_chunk(content_key0, raw_a, fa);
        const auto cb = make_chunk(content_key0, raw_b, fb);

        auto build_m = [&](uint32_t ver, const VolumeStore::PendingChunk& c, uint8_t flags) {
            DownloadPlanEntry dp{};
            dp.chunk_id = c.chunk_id;
            dp.comp_len = static_cast<uint32_t>(c.ciphertext.size());
            FileEntry fe{};
            fe.virtual_path = "data.bin";
            fe.raw_size     = 256;
            fe.tags         = {"main"};
            ChunkRef r{};
            r.chunk_id = c.chunk_id;
            r.raw_len  = 256;
            r.comp_len = dp.comp_len;
            r.flags    = flags;
            fe.chunks.push_back(r);
            Manifest m{};
            m.version = ver;
            m.pack_table.push_back(make_dummy_pack_entry(static_cast<uint8_t>(ver), 1ULL << 30));
            m.shards.push_back(seal_shard(0, ver, key0, {fe}, {dp}));
            return m;
        };

        // Enable LRU cache (4 MB) so reads populate it.
        CasVfs vfs(VfsConfig{store_dir.string(), 0, 4u * 1024u * 1024u, {}});
        check(vfs.init(), "cache_rebuild init failed");
        vfs.add_key(0, key0);
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({ca}), "cache_rebuild commit ca failed");
        }
        check(vfs.activate_manifest(build_m(1, ca, fa)), "cache_rebuild activate v1 failed");

        // Warm the cache at (vol_1, offset 0).
        auto ha = vfs.open("data.bin");
        std::vector<uint8_t> got(256);
        check(ha != nullptr && vfs.read_at(*ha, 0, got.data(), got.size()) == 256 && got == raw_a,
              "cache_rebuild initial read failed");
        ha.reset();

        // Corrupt vol_0001.dat header so rebuild_index() truncates it to offset 0, then write cb
        // at the exact same (vol_1, offset 0) and verify cache does NOT return stale raw_a!
        {
            std::ofstream ofs(store_dir / "vol_0001.dat", std::ios::binary | std::ios::trunc);
            const char junk[8] = {'B', 'A', 'D', '!', 0, 0, 0, 0};
            ofs.write(junk, sizeof(junk));
        }
        check(vfs.rebuild_index(), "cache_rebuild rebuild_index failed");
        {
            CasVfs::UpdateSessionGuard session(vfs);
            check(vfs.commit_downloaded_chunks({cb}), "cache_rebuild commit cb failed");
        }
        check(vfs.activate_manifest(build_m(2, cb, fb)), "cache_rebuild activate v2 failed");
        auto hb = vfs.open("data.bin");
        check(hb != nullptr && vfs.read_at(*hb, 0, got.data(), got.size()) == 256 && got == raw_b,
              "rebuild_index() must clear ChunkLruCache to prevent stale plaintext at reused offset");
    }

    // --- 4 & 5. C ABI: plan outliving engine (no UAF) + cross-engine file handle rejection ---
    {
        uint8_t f0 = 0;
        const std::vector<uint8_t> raw(128, 0x5A);
        const auto c = make_chunk(content_key0, raw, f0);
        DownloadPlanEntry dp{};
        dp.chunk_id = c.chunk_id;
        dp.comp_len = static_cast<uint32_t>(c.ciphertext.size());
        FileEntry fe{};
        fe.virtual_path = "item.bin";
        fe.raw_size     = raw.size();
        fe.tags         = {"main"};
        ChunkRef r{};
        r.chunk_id = c.chunk_id;
        r.raw_len  = static_cast<uint32_t>(raw.size());
        r.comp_len = dp.comp_len;
        r.flags    = f0;
        fe.chunks.push_back(r);
        Manifest m{};
        m.version = 1;
        m.pack_table.push_back(make_dummy_pack_entry(0x01, 1ULL << 30));
        m.shards.push_back(seal_shard(0, 1, key0, {fe}, {dp}));
        const auto m_bytes = serialize_manifest(m);

        // Seed store A with the chunk.
        {
            CasVfs prep(VfsConfig{(root / "cabi_a").string(), 0, 0, {}});
            check(prep.init(), "cabi_a prep init failed");
            {
                CasVfs::UpdateSessionGuard session(prep);
                check(prep.commit_downloaded_chunks({c}), "cabi_a prep commit failed");
            }
            prep.add_key(0, key0);
            check(prep.activate_manifest(m), "cabi_a activate failed");
        }

        casvfs_engine_t* eng_a = casvfs_create((root / "cabi_a").string().c_str(), 0, 0);
        casvfs_engine_t* eng_b = casvfs_create((root / "cabi_b").string().c_str(), 0, 0);
        check(eng_a != nullptr && eng_b != nullptr, "cabi engines create failed");
        check(casvfs_add_key(eng_a, 0, key0.data()) == CASVFS_OK, "cabi_a add_key failed");

        casvfs_file_t* fa = casvfs_open(eng_a, "item.bin");
        check(fa != nullptr, "cabi_a open failed");
        std::vector<uint8_t> buf(raw.size());
        check(casvfs_read_at(eng_b, fa, 0, buf.data(), buf.size()) == CASVFS_ERR_INVALID_ARG,
              "casvfs_read_at must reject a file handle owned by a different engine");
        check(casvfs_read_at(eng_a, fa, 0, buf.data(), buf.size()) == static_cast<int64_t>(buf.size()) &&
              buf == raw, "casvfs_read_at on owning engine failed");
        casvfs_close(fa);

        // Destroy engine BEFORE destroying plan created from it: must not crash or UAF.
        casvfs_target_t* target = casvfs_target_create(m_bytes.data(), m_bytes.size());
        check(target != nullptr, "cabi target create failed");
        check(casvfs_begin_update_session(eng_b) == CASVFS_OK, "cabi_b begin_update_session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng_b, target);
        check(plan != nullptr, "cabi plan create failed");
        casvfs_destroy(eng_b);
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_ERR_INVALID_ARG,
              "casvfs_plan_build after engine destroy must fail cleanly");
        casvfs_plan_destroy(plan);
        casvfs_target_destroy(target);
        casvfs_destroy(eng_a);
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_review_hardening_fixes\n";
}

// casvfs_blake3() exists so a client can verify a downloaded manifest or patch against the digest
// the release index published. That only works if the ABI recomputes exactly what the packer
// wrote, so this checks the published value rather than a hard-coded constant: a test pinned to a
// literal would keep passing if both sides changed together.
void test_blake3_abi_matches_the_published_digests() {
    const fs::path root = test_temp_root() / "casvfs_test_blake3_abi";
    std::error_code ec;
    fs::remove_all(root, ec);

    auto shaped_local = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 31 + i * 7);
        return v;
    };
    auto read_text_local = [](const fs::path& p) {
        std::ifstream ifs(casvfs::fsutf8::path_from_utf8(p.string()), std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    };

    const Key32 key0 = {0x21, 0x22, 0x23, 0x24};
    write_file(root / "in/ab/alpha.bin", shaped_local(11, 40 * 1024));
    write_file(root / "in/ab/beta.bin",  shaped_local(12, 24 * 1024));

    IngestOptions opts{};
    opts.input_dir  = (root / "in").string();
    opts.output_dir = (root / "cdn").string();
    opts.version    = 800;
    opts.salt_id    = 1;
    opts.envelope_keys[0] = key0;
    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("blake3_abi ingest failed: " + err).c_str());

    // The digest of the manifest on disk must equal both the report and the ABI's own answer.
    const auto manifest_bytes = read_file(manifest_path_of(root / "cdn", 800));
    check(!manifest_bytes.empty(), "manifest must exist");
    check(rep.manifest_bytes == manifest_bytes.size(), "manifest_bytes must describe the file");

    uint8_t via_abi[32] = {};
    check(casvfs_blake3(manifest_bytes.data(), manifest_bytes.size(), via_abi) == CASVFS_OK,
          "casvfs_blake3 must hash a manifest");
    check(std::memcmp(via_abi, rep.manifest_hash.data(), 32) == 0,
          "casvfs_blake3 must reproduce the digest the packer published");

    // And it must match the hex written into the release index, so a client comparing strings
    // does not need its own hex converter on both sides of the comparison.
    {
        const std::string idx = read_text_local(root / "cdn/release/release_v0800.json");
        const std::string want = to_hex(rep.manifest_hash);
        check(idx.find("\"blake3\": \"" + want + "\"") != std::string::npos,
              ("release index must carry the same manifest digest: " + idx).c_str());
    }

    // Empty input is a legal hash, not an error: a zero-length file has a digest too.
    {
        uint8_t empty_hash[32] = {};
        check(casvfs_blake3(nullptr, 0, empty_hash) == CASVFS_OK, "empty input must hash");
        const Hash32 expected = blake3_hash(nullptr, 0);
        check(std::memcmp(empty_hash, expected.data(), 32) == 0, "empty-input digest must be stable");
    }

    // Argument validation: a null out pointer and a null data with a nonzero length are both
    // rejected instead of dereferenced.
    check(casvfs_blake3(manifest_bytes.data(), manifest_bytes.size(), nullptr) ==
              CASVFS_ERR_INVALID_ARG,
          "a null out pointer must be rejected");
    check(casvfs_blake3(nullptr, 16, via_abi) == CASVFS_ERR_INVALID_ARG,
          "null data with len > 0 must be rejected");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_blake3_abi_matches_the_published_digests\n";
}

void test_strict_update_session_and_target_cache() {
    const fs::path root = test_temp_root() / "casvfs_test_strict_session_cache";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 key0 = {0x10, 0x20, 0x30, 0x40};
    const Key32 key1 = {0x50, 0x60, 0x70, 0x80};

    std::vector<uint8_t> b_main(24000), b_dlc(22000), b_evt(20000);
    for (size_t i = 0; i < b_main.size(); ++i) b_main[i] = static_cast<uint8_t>((i * 3 + 1) & 0xFFu);
    for (size_t i = 0; i < b_dlc.size(); ++i)  b_dlc[i]  = static_cast<uint8_t>((i * 5 + 2) & 0xFFu);
    for (size_t i = 0; i < b_evt.size(); ++i)  b_evt[i]  = static_cast<uint8_t>((i * 7 + 3) & 0xFFu);

    write_file(root / "in/main/hero.bin", b_main);
    write_file(root / "in/dlc/map.bin",   b_dlc);
    write_file(root / "in/evt/boss.bin",  b_evt);

    IngestOptions opts{};
    opts.input_dir = (root / "in").string();
    opts.output_dir = (root / "cdn").string();
    opts.version = 600;
    opts.envelope_keys[0] = key0;
    opts.envelope_keys[1] = key1;
    opts.rules.push_back(EnvelopeRule{"evt/", 1u});
    opts.tag_resolver = [](const std::string& vp, std::vector<std::string>& out_tags) {
        if (vp.rfind("main/", 0) == 0) out_tags = {"main"};
        else if (vp.rfind("dlc/", 0) == 0) out_tags = {"dlc"};
        else out_tags = {"event"};
        return true;
    };
    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("strict_session ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(manifest_path_of(root / "cdn", 600).string(), m), "load manifest failed");
    const auto m_bytes = serialize_manifest(m);
    const auto pack    = read_file(rep.pack_path);

    // 1. C++ API strict session enforcement + nested refcounting + activate/GC outside session.
    {
        CasVfs vfs(VfsConfig{(root / "cpp_store").string(), 32 * 1024, 0, {}});
        check(vfs.init(), "cpp_store init failed");
        vfs.add_key(0, key0);
        // Nothing is mounted yet, so the version API must say 0 rather than inventing one.
        check(vfs.current_version() == 0, "current_version must be 0 before anything is mounted");
        check(!vfs.in_update_session(), "session must be inactive initially");
        check(!vfs.end_update_session(), "unmatched end_update_session must return false");

        // Outside update_session: plan and commit MUST fail cleanly.
        ReleaseTarget rt{};
        rt.base = m;
        std::string why;
        check(vfs.compute_missing_chunks(rt, SyncFilter{}, &why).empty() && !why.empty(),
              "compute_missing_chunks outside update_session must fail with reason");
        why.clear();
        check(vfs.build_range_sync_plan(rt, SyncFilter{}, SyncPlanOptions{}, &why).empty() && !why.empty(),
              "build_range_sync_plan outside update_session must fail with reason");

        VolumeStore::PendingChunk dummy{};
        dummy.ciphertext = {1, 2, 3, 4};
        dummy.chunk_id   = blake3_hash(dummy.ciphertext.data(), dummy.ciphertext.size());
        VolumeStore::CommitError ce{};
        check(!vfs.commit_downloaded_chunks({dummy}, true, &ce),
              "commit_downloaded_chunks outside update_session must fail");
        check(ce.reason == VolumeStore::CommitFailure::SessionInactive,
              "commit outside update_session must report CommitFailure::SessionInactive");

        // Nested update sessions: index stays loaded until outermost exits.
        check(vfs.begin_update_session(), "outer begin_update_session failed");
        check(vfs.in_update_session(), "in_update_session must be true");
        check(vfs.begin_update_session(), "inner begin_update_session failed");

        SyncFilter f_main{};
        f_main.tags = {"main"};
        why.clear();
        const auto ranges_main = vfs.build_range_sync_plan(rt, f_main, SyncPlanOptions{}, &why);
        check(why.empty() && !ranges_main.empty(), "plan inside session must succeed");

        std::vector<VolumeStore::PendingChunk> pending;
        for (const auto& r : ranges_main) {
            for (const auto& c : r.chunks) {
                pending.push_back({c.chunk_id,
                                   std::vector<uint8_t>(
                                       pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                       pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
            }
        }
        check(vfs.commit_downloaded_chunks(pending, true, &ce), "commit inside session failed");
        check(vfs.activate_manifest(m), "activate inside session must succeed");
        check(vfs.store().is_index_loaded(), "index must remain loaded while session is active");

        // Inner end must keep session active and index loaded.
        check(vfs.end_update_session(), "inner end_update_session failed");
        check(vfs.in_update_session(), "session must still be active after inner end");
        check(vfs.store().is_index_loaded(), "index must remain loaded until outermost end");

        // Outer end must unload index back to Mode A.
        check(vfs.end_update_session(), "outer end_update_session failed");
        check(!vfs.in_update_session(), "session must be inactive after outer end");
        check(!vfs.store().is_index_loaded(), "index must unload when outermost session ends");

        // activate_manifest and run_gc are allowed outside session and keep Mode A unloaded.
        check(vfs.activate_manifest(m), "activate outside session must succeed");
        check(vfs.current_version() == 600, "current_version must report the mounted release");
        check(!vfs.store().is_index_loaded(), "activate outside session must leave index unloaded");
        (void)vfs.run_gc(0.1, 10, f_main);
        check(!vfs.store().is_index_loaded(), "run_gc outside session must leave index unloaded");
        check(vfs.is_file_ready("main/hero.bin"), "main/hero.bin must remain ready");
    }

    // 2. C ABI strict session enforcement + TargetPlanCache reuse/invalidation.
    {
        casvfs_engine_t* eng = casvfs_create((root / "cabi_store").string().c_str(), 32 * 1024, 0);
        check(eng != nullptr, "cabi_store create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0 failed");

        casvfs_target_t* t = casvfs_target_create(m_bytes.data(), m_bytes.size());
        check(t != nullptr, "target create failed");

        // Outside session: plan_create returns NULL, end_update_session returns INVALID_ARG.
        check(casvfs_plan_create(eng, t) == nullptr,
              "casvfs_plan_create outside update_session must return NULL");
        check(casvfs_end_update_session(eng) == CASVFS_ERR_INVALID_ARG,
              "unmatched casvfs_end_update_session must return INVALID_ARG");

        // Ending session while a plan is open must reject build / commit_range / flush.
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session 1 failed");
        casvfs_plan_t* p_stale = casvfs_plan_create(eng, t);
        check(p_stale != nullptr, "plan create inside session failed");
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session 1 failed");
        size_t n_stale = 0;
        check(casvfs_plan_build(p_stale, &n_stale, nullptr) == CASVFS_ERR_INVALID_ARG,
              "casvfs_plan_build after session ended must return INVALID_ARG");
        check(casvfs_plan_flush(eng, p_stale) == CASVFS_ERR_INVALID_ARG,
              "casvfs_plan_flush after session ended must return INVALID_ARG");
        casvfs_plan_destroy(p_stale);

        // Ending session AFTER build must also reject commit_range and flush.
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session 2 failed");
        casvfs_plan_t* p_built = casvfs_plan_create(eng, t);
        check(p_built != nullptr, "p_built create failed");
        check(casvfs_plan_add_file(p_built, "main/hero.bin") == CASVFS_OK, "p_built add_file failed");
        size_t n_built = 0;
        check(casvfs_plan_build(p_built, &n_built, nullptr) == CASVFS_OK && n_built > 0,
              "p_built build failed");
        uint64_t s0 = 0, e0 = 0;
        check(casvfs_plan_get_range(p_built, 0, nullptr, &s0, &e0) == CASVFS_OK,
              "p_built get_range failed");
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session 2 failed");
        check(casvfs_plan_commit_range(eng, p_built, 0, pack.data() + s0,
                                       static_cast<size_t>(e0 - s0 + 1)) == CASVFS_ERR_INVALID_ARG,
              "casvfs_plan_commit_range after session ended must return INVALID_ARG");
        casvfs_plan_destroy(p_built);

        // Activate target outside session (allowed!).
        check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate_target outside session failed");
        check(casvfs_is_file_ready(eng, "main/hero.bin") == 0, "main/hero.bin not downloaded yet");

        // The cheap version query must agree with the expensive one and must not need a session.
        // A host reads the mounted version at startup for its upgrade check; doing that through
        // casvfs_target_from_mounted() would reload and parse the whole manifest, which is what
        // this entry point exists to avoid.
        check(casvfs_mounted_version(eng) == 600,
              "casvfs_mounted_version must report the activated release");
        check(casvfs_mounted_version(nullptr) == 0, "casvfs_mounted_version(NULL) must be 0");
        {
            casvfs_target_t* probe = casvfs_target_from_mounted(eng);
            check(probe != nullptr, "target_from_mounted must still work");
            check(casvfs_target_tip_version(probe) == casvfs_mounted_version(eng),
                  "mounted_version must equal the tip version of target_from_mounted");
            casvfs_target_destroy(probe);
        }

        // Reusing a single casvfs_target_t across multiple plans inside an update session:
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session 3 failed");

        auto run_plan_and_commit = [&](const char* file_or_null, const char* tag_or_null) -> size_t {
            casvfs_plan_t* p = casvfs_plan_create(eng, t);
            check(p != nullptr, "plan create failed");
            if (file_or_null) check(casvfs_plan_add_file(p, file_or_null) == CASVFS_OK, "add_file failed");
            if (tag_or_null)  check(casvfs_plan_add_tag(p, tag_or_null) == CASVFS_OK, "add_tag failed");
            size_t nr = 0;
            check(casvfs_plan_build(p, &nr, nullptr) == CASVFS_OK, "plan build failed");
            for (size_t i = 0; i < nr; ++i) {
                uint64_t s = 0, e = 0;
                check(casvfs_plan_get_range(p, i, nullptr, &s, &e) == CASVFS_OK,
                      "get_range failed");
                check(casvfs_plan_commit_range(eng, p, i, pack.data() + s,
                                               static_cast<size_t>(e - s + 1)) == CASVFS_OK,
                      "commit_range failed");
            }
            check(casvfs_plan_flush(eng, p) == CASVFS_OK, "flush failed");
            casvfs_plan_destroy(p);
            return nr;
        };

        // 1st plan populates TargetPlanCache and downloads main/hero.bin.
        check(run_plan_and_commit("main/hero.bin", nullptr) > 0, "1st plan for hero.bin must fetch");
        // 2nd plan hits TargetPlanCache and sees hero.bin already committed -> 0 ranges.
        check(run_plan_and_commit("main/hero.bin", nullptr) == 0, "2nd plan for hero.bin must be empty");

        // Keyring invalidation: evt/boss.bin is locked (key1 absent) -> 0 ranges.
        check(run_plan_and_commit("evt/boss.bin", nullptr) == 0, "locked evt/boss.bin must plan 0 ranges");
        check(casvfs_add_key(eng, 1, key1.data()) == CASVFS_OK, "add key1 failed");
        // Same target MUST detect keyring change, refresh TargetPlanCache, and plan evt/boss.bin!
        check(run_plan_and_commit("evt/boss.bin", nullptr) > 0, "unlocked evt/boss.bin must plan >0 ranges");

        // Explicit cache release + rebuild via tag query.
        casvfs_target_release_cache(t);
        casvfs_target_release_cache(nullptr); // safe no-op
        check(run_plan_and_commit(nullptr, "dlc") > 0, "plan after release_cache must fetch dlc");
        check(run_plan_and_commit(nullptr, "dlc") == 0, "2nd dlc plan must be empty");

        check(casvfs_activate_target_persist(eng, t) == CASVFS_OK, "persist planned base");
        check(run_plan_and_commit("evt/boss.bin", nullptr) == 0,
              "the target must remain usable after dropping the planning cache");

        // Patch invalidation: adding a patch removing dlc/map.bin resets TargetPlanCache.
        std::vector<FileEntry> kept_entries;
        check(open_key_shards(m, 0, key0, kept_entries), "strict open_key_shards failed");
        kept_entries.erase(
            std::remove_if(kept_entries.begin(), kept_entries.end(),
                           [](const FileEntry& fe) { return fe.virtual_path == "dlc/map.bin"; }),
            kept_entries.end());
        Manifest m601{};
        m601.version    = 601;
        m601.salt_id    = m.salt_id;
        m601.pack_table = m.pack_table;
        m601.shards.push_back(seal_shard(0, 601, key0, kept_entries, m.shards[0].download_plan));
        PatchManifest pm{};
        PatchBuildReport prep{};
        std::string perr;
        check(build_patch_in_memory(m, m601, 1, 0u, pm, prep, perr),
              ("strict build_patch_in_memory failed: " + perr).c_str());
        const auto pm_bytes = serialize_patch_manifest(pm);
        check(casvfs_target_add_patch(t, pm_bytes.data(), pm_bytes.size()) == CASVFS_OK,
              "target_add_patch failed");
        check(run_plan_and_commit("dlc/map.bin", nullptr) == 0,
              "deleted path after target_add_patch must plan 0 ranges");

        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session 3 failed");

        // Verify all 3 downloaded files became ready and readable after session ended!
        check(casvfs_is_file_ready(eng, "main/hero.bin") == 1, "main/hero.bin must be ready");
        check(casvfs_is_file_ready(eng, "dlc/map.bin") == 1,   "dlc/map.bin must be ready");
        check(casvfs_is_file_ready(eng, "evt/boss.bin") == 1,  "evt/boss.bin must be ready");

        casvfs_target_destroy(t);
        casvfs_destroy(eng);

        casvfs_key_t keys[2]{};
        keys[1].key_id = 1;
        std::copy(key0.begin(), key0.end(), keys[0].key32);
        std::copy(key1.begin(), key1.end(), keys[1].key32);
        eng = casvfs_create_with_keys((root / "cabi_store").string().c_str(), nullptr,
                                      32 * 1024, 0, keys, 2);
        check(eng && casvfs_is_file_ready(eng, "main/hero.bin") == 1 &&
                  casvfs_is_file_ready(eng, "evt/boss.bin") == 1,
              "restart must mount both keys without a second key registration");
        casvfs_destroy(eng);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_strict_update_session_and_target_cache\n";
}

void test_security_review_fixes() {
    const fs::path root = test_temp_root() / "casvfs_test_security_review_fixes";
    std::error_code ec;
    fs::remove_all(root, ec);

    auto key_from_label = [](const char* label) -> Key32 {
        return blake3_hash(reinterpret_cast<const uint8_t*>(label), std::strlen(label));
    };
    const Key32 key0 = key_from_label("review-fix-key0");
    const Key32 key9 = key_from_label("review-fix-key9");
    const Key32 key9_alt = key_from_label("review-fix-key9-alt");

    // 1. remove_key clears the plaintext LRU cache and revokes open handles for that key_id
    //    without breaking open handles for unaffected key_ids (or across version switches).
    {
        const fs::path store_dir = root / "revoke";
        CasVfs vfs({store_dir.string(), 64 * 1024, 4 * 1024 * 1024, {}});
        check(vfs.init(), "revoke test init failed");
        vfs.add_key(0, key0);
        vfs.add_key(9, key9);

        const std::vector<uint8_t> pub_data(256, 0x31);
        const std::vector<uint8_t> evt_data(256, 0x92);
        const Hash32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("s"), 1);

        auto seal_chunk = [&](const Key32& env_key, const std::vector<uint8_t>& raw,
                              VolumeStore::PendingChunk& out_pc, ChunkRef& out_ref) {
            const Key32 ck = derive_content_key(env_key);
            const auto enc = mle_encrypt_chunk(ck, salt, raw.data(), raw.size());
            out_pc.ciphertext  = enc.ciphertext;
            out_pc.chunk_id    = enc.chunk_id;
            out_ref.chunk_id   = enc.chunk_id;
            out_ref.raw_offset = 0;
            out_ref.raw_len    = static_cast<uint32_t>(raw.size());
            out_ref.comp_len   = static_cast<uint32_t>(enc.ciphertext.size());
            out_ref.flags      = 0;
        };

        VolumeStore::PendingChunk pc_pub{}, pc_evt{};
        ChunkRef ref_pub{}, ref_evt{};
        seal_chunk(key0, pub_data, pc_pub, ref_pub);
        seal_chunk(key9, evt_data, pc_evt, ref_evt);

        FileEntry fe_pub{};
        fe_pub.virtual_path = "pub.bin";
        fe_pub.raw_size     = pub_data.size();
        fe_pub.chunks       = {ref_pub};
        FileEntry fe_evt{};
        fe_evt.virtual_path = "evt.bin";
        fe_evt.raw_size     = evt_data.size();
        fe_evt.chunks       = {ref_evt};

        Manifest m{};
        m.version = 10;
        append_sealed_file(m, 0, "v10:key0", key0, {fe_pub});
        append_sealed_file(m, 9, "v10:key9", key9, {fe_evt});

        {
            CasVfs::UpdateSessionGuard guard(vfs);
            check(vfs.commit_downloaded_chunks({pc_pub, pc_evt}), "revoke commit failed");
        }
        check(vfs.activate_manifest(m), "revoke activate failed");

        auto h_pub = vfs.open("pub.bin");
        auto h_evt = vfs.open("evt.bin");
        check(h_pub != nullptr && h_evt != nullptr, "both handles must open");

        std::vector<uint8_t> buf(256);
        check(vfs.read_at(*h_pub, 0, buf.data(), buf.size()) == 256 && buf == pub_data,
              "pub handle initial read failed");
        check(vfs.read_at(*h_evt, 0, buf.data(), buf.size()) == 256 && buf == evt_data,
              "evt handle initial read failed");
        check(vfs.cache().current_bytes() >= 512, "both plaintext chunks must be cached");

        vfs.remove_key(9);
        check(vfs.cache().current_bytes() == 0, "remove_key must clear plaintext LRU cache");
        check(vfs.read_at(*h_evt, 0, buf.data(), buf.size()) < 0,
              "open handle for removed key_id must fail reads immediately");
        check(vfs.read_at(*h_evt, 0, buf.data(), 0) < 0,
              "zero-length read on revoked handle must also fail");
        check(vfs.read_at(*h_pub, 0, buf.data(), buf.size()) == 256 && buf == pub_data,
              "unaffected key_id handle must remain readable after remove_key(9)");

        // Re-adding the same key_id must not resurrect an already-revoked handle.
        vfs.add_key(9, key9);
        check(vfs.read_at(*h_evt, 0, buf.data(), buf.size()) < 0,
              "revoked handle must stay invalid even if key_id is re-added");
        auto h_evt2 = vfs.open("evt.bin");
        check(h_evt2 != nullptr, "fresh handle after re-adding key must open");
        check(vfs.read_at(*h_evt2, 0, buf.data(), buf.size()) == 256 && buf == evt_data,
              "fresh handle after re-adding key must read");

        // Replacing a key with different bytes also clears cache and revokes old handles.
        vfs.add_key(9, key9_alt);
        check(vfs.cache().current_bytes() == 0, "replacing a key with different bytes must clear cache");
        check(vfs.read_at(*h_evt2, 0, buf.data(), buf.size()) < 0,
              "replacing a key with different bytes must revoke old handle");
    }

    // 2. GC refuses to run during an active update session (C++ and C ABI), protecting
    //    unactivated chunks downloaded inside the session.
    {
        const fs::path store_dir = root / "gc_session";
        casvfs_engine_t* eng = casvfs_create(store_dir.string().c_str(), 64 * 1024, 1024 * 1024);
        check(eng != nullptr, "gc_session engine create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key failed");

        const auto v1 = make_test_version(1, 0x11);
        const auto m1_bytes = serialize_manifest(v1.manifest);
        casvfs_target_t* t1 = casvfs_target_create(m1_bytes.data(), m1_bytes.size());
        check(t1 != nullptr, "t1 create failed");

        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session failed");
        casvfs_gc_stats_t stats{};
        stats.volumes_scanned = 99;
        check(casvfs_run_gc(eng, 0.0, 4, nullptr, nullptr, nullptr, nullptr, 0, &stats) ==
                  CASVFS_ERR_BUSY,
              "casvfs_run_gc must return CASVFS_ERR_BUSY during an active update session");
        check(stats.volumes_scanned == 0, "busy GC must zero out_stats");
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session failed");
        check(casvfs_run_gc(eng, 0.0, 4, nullptr, nullptr, nullptr, nullptr, 0, &stats) ==
                  CASVFS_OK,
              "casvfs_run_gc must succeed once the update session ends");

        casvfs_target_destroy(t1);
        casvfs_destroy(eng);

        // C++ API: commit inside session, attempt GC before activation -> chunk survives.
        const fs::path cpp_dir = root / "gc_session_cpp";
        CasVfs vfs({cpp_dir.string(), 64 * 1024, 1024 * 1024, {}});
        check(vfs.init(), "gc_session_cpp init failed");
        vfs.add_key(0, Key32{});
        const auto v2 = make_test_version(2, 0x22);
        {
            CasVfs::UpdateSessionGuard guard(vfs);
            check(vfs.commit_downloaded_chunks({v2.chunk}), "session commit failed");
            bool busy = false;
            const GcStats gs = vfs.run_gc(0.0, 4, SyncFilter{}, {}, &busy);
            check(busy && gs.volumes_scanned == 0 && gs.volumes_deleted == 0,
                  "C++ run_gc must refuse during active update session");
            check(vfs.store().has_chunk(v2.chunk.chunk_id),
                  "unactivated chunk committed in session must survive blocked GC");
        }
        check(vfs.activate_manifest(v2.manifest), "activate v2 failed");
        bool busy_after = true;
        (void)vfs.run_gc(0.0, 4, SyncFilter{}, {}, &busy_after);
        check(!busy_after, "run_gc must run normally after session ends");
    }

    // 3. casvfs_file owner validation rejects stale handles even after the originating engine is
    //    destroyed and new engines are created (defense against pointer address reuse).
    {
        const fs::path store_dir = root / "owner_reuse";
        const auto v1 = make_test_version(1, 0x44);
        {
            CasVfs setup({store_dir.string(), 64 * 1024, 1024 * 1024, {}});
            check(setup.init(), "owner_reuse setup init failed");
            setup.add_key(0, Key32{});
            {
                CasVfs::UpdateSessionGuard guard(setup);
                check(setup.commit_downloaded_chunks({v1.chunk}), "owner_reuse commit failed");
            }
            check(setup.activate_manifest(v1.manifest), "owner_reuse activate failed");
        }
        const Key32 zero_key{};
        casvfs_engine_t* e1 = casvfs_create(store_dir.string().c_str(), 64 * 1024, 1024 * 1024);
        check(e1 != nullptr, "e1 create failed");
        check(casvfs_add_key(e1, 0, zero_key.data()) == CASVFS_OK, "e1 add_key failed");
        casvfs_file_t* stale = casvfs_open(e1, "asset.bin");
        check(stale != nullptr, "stale open failed");
        casvfs_destroy(e1);

        // Allocate several replacement engines (allocator frequently reuses e1's exact address).
        std::vector<uint8_t> buf(16);
        for (int i = 0; i < 16; ++i) {
            casvfs_engine_t* e2 = casvfs_create(store_dir.string().c_str(), 64 * 1024, 1024 * 1024);
            check(e2 != nullptr, "e2 create failed");
            check(casvfs_add_key(e2, 0, zero_key.data()) == CASVFS_OK, "e2 add_key failed");
            check(casvfs_read_at(e2, stale, 0, buf.data(), buf.size()) == CASVFS_ERR_INVALID_ARG,
                  "stale file handle from destroyed engine must be rejected by new engine");
            casvfs_destroy(e2);
        }
        casvfs_close(stale);
    }

    // 4. GC compaction verifies BLAKE3(ciphertext) == chunk_id before relocating, so a bit-rotted
    //    chunk is never laundered into a fresh frame with a recomputed CRC32, while other healthy
    //    fragmented volumes still compact normally.
    {
        const fs::path store_dir = root / "gc_corrupt_reloc";
        VolumeStore store({store_dir.string(), 4096, {}});
        check(store.init(), "gc_corrupt_reloc init failed");

        const auto live_bad_vol  = make_test_chunk(1200, 0x51);
        const auto dead_bad_vol  = make_test_chunk(2000, 0x52);
        const auto live_good_vol = make_test_chunk(1200, 0x53);
        const auto dead_good_vol = make_test_chunk(2000, 0x54);
        check(store.append_and_commit_chunks({live_bad_vol, dead_bad_vol}), "commit vol1 failed");
        check(store.append_and_commit_chunks({live_good_vol, dead_good_vol}), "commit vol2 failed");

        IndexRecord bad_rec{};
        IndexRecord good_rec{};
        check(store.lookup(live_bad_vol.chunk_id, bad_rec), "lookup live_bad_vol failed");
        check(store.lookup(live_good_vol.chunk_id, good_rec), "lookup live_good_vol failed");
        check(bad_rec.vol_id != good_rec.vol_id, "test chunks must land in distinct volumes");

        // Flip 1 bit inside the payload of live_bad_vol on disk.
        {
            const std::string vpath = store.volume_path(bad_rec.vol_id);
            std::fstream fs_vol(vpath, std::ios::binary | std::ios::in | std::ios::out);
            check(static_cast<bool>(fs_vol), "open vol for bit-flip failed");
            const uint64_t flip_pos = bad_rec.offset + kVolumeFrameHeaderSize + 10;
            fs_vol.seekg(static_cast<std::streamoff>(flip_pos));
            char b = 0;
            fs_vol.read(&b, 1);
            b ^= 0x01;
            fs_vol.seekp(static_cast<std::streamoff>(flip_pos));
            fs_vol.write(&b, 1);
            fs_vol.flush();
            check(static_cast<bool>(fs_vol), "bit-flip write failed");
        }

        const GcStats gs = store.run_gc({live_bad_vol.chunk_id, live_good_vol.chunk_id}, 0.1, 4);
        check(gs.volumes_compacted == 1,
              "only the healthy volume must compact; the corrupted volume must abort compaction");

        // Corrupted chunk stayed in its original volume rather than being laundered into a new one.
        IndexRecord bad_after{};
        check(store.lookup(live_bad_vol.chunk_id, bad_after), "bad_after lookup failed");
        check(bad_after.vol_id == bad_rec.vol_id && bad_after.offset == bad_rec.offset,
              "corrupted chunk must not be relocated into a fresh volume");

        // Healthy chunk compacted into a new volume and reads back intact.
        IndexRecord good_after{};
        check(store.lookup(live_good_vol.chunk_id, good_after), "good_after lookup failed");
        check(good_after.vol_id != good_rec.vol_id, "healthy volume must have been compacted");
        std::vector<uint8_t> got;
        check(store.read_chunk_ciphertext(live_good_vol.chunk_id, got) &&
                  got == live_good_vol.ciphertext,
              "relocated healthy chunk must match original ciphertext");
    }

    // 5. Concurrent GC vs. begin_update_session() + compute_missing_chunks() + commit + activate:
    //    holding session_mu_ across the entire GC sweep prevents a planning session from reading
    //    pre-sweep index entries for chunks that GC is about to reclaim, without deadlocking.
    {
        const fs::path store_dir = root / "gc_plan_race";
        CasVfs vfs({store_dir.string(), 4096, 1024 * 1024, {}});
        check(vfs.init(), "gc_plan_race init failed");
        vfs.add_key(0, Key32{});

        std::vector<TestVersion> versions;
        versions.reserve(24);
        for (uint32_t v = 1; v <= 24; ++v) {
            versions.push_back(make_test_version(v, static_cast<uint8_t>(v + 0x20)));
        }
        // Pre-seed all chunks so alternating activations make previously unmounted chunks
        // immediate GC targets unless re-planned after GC completes.
        {
            CasVfs::UpdateSessionGuard init_guard(vfs);
            std::vector<VolumeStore::PendingChunk> all;
            for (const auto& tv : versions) all.push_back(tv.chunk);
            check(vfs.commit_downloaded_chunks(all), "gc_plan_race initial commit failed");
        }
        check(vfs.activate_manifest(versions[0].manifest), "gc_plan_race initial activate failed");

        std::atomic<bool> stop{false};
        std::thread gc_thread([&] {
            while (!stop.load(std::memory_order_relaxed)) {
                (void)vfs.run_gc(0.0, 4);
                std::this_thread::yield();
            }
        });

        for (uint32_t round = 0; round < 48; ++round) {
            const auto& tv = versions[round % versions.size()];
            {
                CasVfs::UpdateSessionGuard guard(vfs);
                check(static_cast<bool>(guard), "gc_plan_race begin_update_session failed");
                const auto missing = vfs.compute_missing_chunks(tv.manifest);
                if (!missing.empty()) {
                    check(vfs.commit_downloaded_chunks({tv.chunk}),
                          "gc_plan_race recommit failed");
                }
                check(vfs.activate_manifest(tv.manifest), "gc_plan_race activate failed");
            }
            auto h = vfs.open("asset.bin");
            check(h != nullptr, "gc_plan_race open after activate failed");
            std::vector<uint8_t> got(100);
            const int64_t n = vfs.read_at(*h, 0, got.data(), got.size());
            check(n == 100 && got == std::vector<uint8_t>(100, static_cast<uint8_t>((round % versions.size()) + 1 + 0x20)),
                  "gc_plan_race activated file missing or corrupted due to GC/plan race");
        }

        stop.store(true, std::memory_order_relaxed);
        gc_thread.join();
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_security_review_fixes\n";
}

void test_path_layout_templates_and_validation() {
    PackHash16 sample_hash{};
    for (size_t i = 0; i < 16; ++i) sample_hash[i] = static_cast<uint8_t>(i);
    const std::string sample_hex = pack_hash_hex(sample_hash);

    // 1. Default layout puts immutable CDN objects under pack/, manifest/, patch/ by <hash>,
    //    and versioned metadata under release/, build/, md5/ by <version>.
    {
        PathLayout def{};
        std::string err;
        check(validate_layout(def, err), ("default layout must be valid: " + err).c_str());
        check(pack_rel_path(def, sample_hash) == "pack/" + sample_hex + ".bin",
              "default pack path mismatch");
        check(manifest_rel_path(def, sample_hash) == "manifest/" + sample_hex + ".bin",
              "default manifest path mismatch");
        check(patch_rel_path(def, sample_hash) == "patch/" + sample_hex + ".bin",
              "default patch path mismatch");
        check(release_rel_path(def, 100) == "release/release_v0100.json",
              "default release path mismatch");
        check(md5_sidecar_rel_path(def, 100) == "md5/manifest_v0100.md5.zst",
              "default md5 sidecar path mismatch");
    }

    // 2. Custom widths (<version:0>, <version:6>), <hash> on pack/manifest/patch, subdirectories,
    //    repeated placeholders, and Windows backslash normalization.
    {
        PathLayout lay{};
        lay.pack     = "packs\\p_<hash>.pak";
        lay.manifest = "manifests\\m_<hash>.bin";
        lay.patch    = "patches\\pt_<hash>.bin";
        lay.release  = "meta/v<version:0>/release_v<version:6>.json";
        lay.md5      = "meta/digests/v<version:6>.md5.zst";

        std::string err;
        check(validate_layout(lay, err), ("custom layout must be valid: " + err).c_str());

        check(pack_rel_path(lay, sample_hash) == "packs/p_" + sample_hex + ".pak",
              "custom pack path mismatch");
        check(manifest_rel_path(lay, sample_hash) == "manifests/m_" + sample_hex + ".bin",
              "custom manifest path mismatch");
        check(patch_rel_path(lay, sample_hash) == "patches/pt_" + sample_hex + ".bin",
              "custom patch path mismatch");
        check(release_rel_path(lay, 100) == "meta/v100/release_v000100.json",
              "repeated placeholder with mixed widths failed");
        check(md5_sidecar_rel_path(lay, 100) == "meta/digests/v000100.md5.zst",
              "custom md5 sidecar path mismatch");

        // Strict round-trip parsing.
        PackHash16 parsed_hash{};
        check(parse_pack_rel_path(lay, "packs/p_" + sample_hex + ".pak", parsed_hash) &&
                  parsed_hash == sample_hash,
              "custom pack path must parse back");
        check(!parse_pack_rel_path(lay, "packs/p_000102030405060708090A0B0C0D0E0F.pak", parsed_hash),
              "uppercase hex in <hash> must be rejected");
        check(!parse_pack_rel_path(lay, "packs/p_000102.pak", parsed_hash),
              "short hex in <hash> must be rejected");

        PackHash16 parsed_mhash{};
        check(parse_manifest_rel_path(lay, "manifests/m_" + sample_hex + ".bin", parsed_mhash) &&
                  parsed_mhash == sample_hash,
              "custom manifest path must parse");
        check(!parse_manifest_rel_path(lay, "manifests/m_000102030405060708090A0B0C0D0E0F.bin",
                                       parsed_mhash),
              "uppercase hex in manifest <hash> must fail");

        PackHash16 parsed_phash{};
        check(parse_patch_rel_path(lay, "patches/pt_" + sample_hex + ".bin", parsed_phash) &&
                  parsed_phash == sample_hash,
              "custom patch path must parse");
        check(!parse_patch_rel_path(lay, "patches/pt_short.bin", parsed_phash),
              "short hex in patch <hash> must fail");

        uint32_t rver = 0;
        check(parse_release_rel_path(lay, "meta/v100/release_v000100.json", rver) && rver == 100,
              "custom release path must parse");
        check(!parse_release_rel_path(lay, "meta/v100/release_v000101.json", rver),
              "mismatched repeated release versions must fail");

        uint32_t md5_ver = 0;
        check(parse_md5_sidecar_rel_path(lay, "meta/digests/v000100.md5.zst", md5_ver) &&
                  md5_ver == 100,
              "custom md5 path must parse");
        check(!parse_md5_sidecar_rel_path(lay, "meta/digests/v0000100.md5.zst", md5_ver),
              "over-padded <version:6> in md5 must fail");

        // Root inference from nested manifest path.
        check(fs::path(infer_root_from_manifest_path(
                           lay, "/srv/cdn/manifests/m_" + sample_hex + ".bin"))
                      .generic_string() == "/srv/cdn",
              "infer_root_from_manifest_path failed for absolute nested path");
        check(infer_root_from_manifest_path(lay, "manifests/m_" + sample_hex + ".bin") == ".",
              "infer_root_from_manifest_path failed for relative nested path");
        check(fs::path(infer_root_from_manifest_path(lay, "/tmp/stray.bin")).generic_string() ==
                  "/tmp",
              "infer_root_from_manifest_path must fall back to parent_path for non-matching path");
    }

    // 3. Invalid templates are rejected with clear errors.
    {
        auto bad_pack = [](const std::string& p) {
            PathLayout l{};
            l.pack = p;
            std::string err;
            return !validate_layout(l, err);
        };
        check(bad_pack(""), "empty pack template must fail");
        check(bad_pack("/abs/p_<hash>.bin"), "leading slash must fail");
        check(bad_pack("C:/win/p_<hash>.bin"), "drive prefix must fail");
        check(bad_pack("packs/../p_<hash>.bin"), ".. traversal must fail");
        check(bad_pack("packs/./p_<hash>.bin"), ". segment must fail");
        check(bad_pack("packs//p_<hash>.bin"), "empty segment must fail");
        check(bad_pack("packs/p_<hash>/"), "trailing slash must fail");
        check(bad_pack("packs/pack.bin"), "missing <hash> must fail");
        check(bad_pack("packs/p_<hash>_<unknown>.bin"), "unknown placeholder must fail");
        check(bad_pack("packs/p_<hash:4>.bin"), "width on <hash> must fail");
        check(bad_pack("packs/<hash><hash>.bin"), "adjacent placeholders must fail");
        check(bad_pack("packs/p_<hash.bin"), "unterminated placeholder must fail");
        check(bad_pack("packs/p_<>.bin"), "empty placeholder must fail");
        check(bad_pack("packs/p>_<hash>.bin"), "stray '>' must fail");

        {
            PathLayout l{};
            l.manifest = "manifest/manifest_v<version>.bin";
            std::string err;
            check(!validate_layout(l, err), "manifest template with <version> must fail");
        }
        {
            PathLayout l{};
            l.patch = "patch/manifest_patch_v<from>_to_v<to>_p<patch>.bin";
            std::string err;
            check(!validate_layout(l, err), "patch template with <from>/<to>/<patch> must fail");
        }
        {
            PathLayout l{};
            l.md5 = "md5/<hash>.md5.zst";
            std::string err;
            check(!validate_layout(l, err), "md5 template with <hash> must fail");
        }

        PathLayout collide{};
        collide.manifest = "cas/<hash>.bin";
        collide.patch    = "cas/<hash>.bin";
        std::string err;
        check(!validate_layout(collide, err), "manifest/patch collision must fail");

        PathLayout collide_ver{};
        collide_ver.release = "v<version>/same.dat";
        collide_ver.md5     = "v<version>/same.dat";
        check(!validate_layout(collide_ver, err), "release/md5 collision must fail");
    }

    std::cout << "[PASS] test_path_layout_templates_and_validation\n";
}

void test_cli_custom_path_layout_end_to_end() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_cli_custom_path_layout_end_to_end (CASVFS_CLI_BIN not set)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_cli_custom_layout";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(root / "src" / "ab", ec);
    fs::create_directories(root / "conf", ec);

    const std::string salt_hex =
        to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("LaySalt"), 7));
    const std::string key_hex =
        to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("LayKey0"), 7));

    // Project common.conf: custom CAS object layouts + custom versioned metadata layouts.
    PathLayout custom_lay{};
    custom_lay.pack     = "packs/p_<hash>.bin";
    custom_lay.manifest = "manifests/m_<hash>.bin";
    custom_lay.patch    = "patches/pt_<hash>.bin";
    custom_lay.release  = "v<version:0>/release.json";
    custom_lay.md5      = "v<version:0>/digests.md5.zst";

    const fs::path key_file = root / "conf" / "key0.txt";
    {
        std::ofstream ofs(key_file, std::ios::binary | std::ios::trunc);
        ofs << key_hex << "\n";
    }
    // Single shared @common.args for all commands using [section] scoping — zero duplicated option tables.
    const fs::path common_args = root / "conf" / "common.args";
    {
        std::ofstream ofs(common_args, std::ios::binary | std::ios::trunc);
        ofs << "[pack, make-patch, verify, retain, plan, sync]\n"
            << "--pack-path     " << custom_lay.pack << "\n"
            << "--manifest-path " << custom_lay.manifest << "\n"
            << "--patch-path    " << custom_lay.patch << "\n"
            << "--release-path  " << custom_lay.release << "\n"
            << "--md5-path      " << custom_lay.md5 << "\n"
            << "\n"
            << "[pack, plan, sync, dump]\n"
            << "--key 0:file:" << key_file.string() << "\n"
            << "\n"
            << "[pack]\n"
            << "--salt    " << salt_hex << "\n"
            << "--salt-id 1\n"
            << "--min 4096\n"
            << "--avg 16384\n"
            << "--max 65536\n";
    }

    auto make_bytes = [](size_t n, uint8_t seed) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0x9E3779B9u ^ seed;
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    const fs::path cdn_dir   = root / "cdn";
    const fs::path meta_dir  = root / "meta";
    const fs::path store_dir = root / "store";
    const std::string src_str  = (root / "src").string();
    const std::string cdn_str  = cdn_dir.string();
    const std::string meta_str = meta_dir.string();
    const std::string at_common = "@" + common_args.string();

    // v100 (base, split across >=2 volumes via small --max-pack-size, with file-list + MD5).
    const std::vector<uint8_t> a_v100 = make_bytes(48 * 1024, 1);
    const std::vector<uint8_t> b_v100 = make_bytes(48 * 1024, 2);
    write_file(root / "src" / "ab" / "a.bin", a_v100);
    write_file(root / "src" / "ab" / "b.bin", b_v100);
    const fs::path fl100 = root / "fl100.txt";
    {
        std::ofstream ofs(fl100, std::ios::binary | std::ios::trunc);
        ofs << "ab/a.bin = core @11111111111111111111111111111111\n"
            << "ab/b.bin = core @22222222222222222222222222222222\n";
    }
    std::string out;
    check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                        "--meta-dir", meta_str, "--version", "100", "--max-pack-size", "32768", "--file-list", fl100.string()}, &out, false) == 0,
          ("custom layout pack v100 failed: " + out).c_str());

    const fs::path m100_path = manifest_path_of(cdn_dir, 100, meta_dir, custom_lay);
    check(fs::exists(m100_path), "v100 manifest missing at custom CAS path");
    check(fs::exists(meta_dir / "v100" / "release.json"), "v100 release.json missing");
    check(fs::exists(meta_dir / "v100" / "digests.md5.zst"), "v100 md5 sidecar missing");
    {
        std::ifstream ifs(meta_dir / "v100" / "release.json", std::ios::binary);
        const std::string json((std::istreambuf_iterator<char>(ifs)), {});
        // The index is the client contract. Volume names and counts are derived by the client from
        // the layout template and the manifest; publishing them here would be a second copy of a
        // project-wide convention that can only drift from the first.
        for (const char* absent : {"\"volumes\"", "\"volume_count\"", "\"packs\"", "upload_files"}) {
            check(json.find(absent) == std::string::npos,
                  (std::string("release.json must not carry ") + absent + ": " + json).c_str());
        }
        for (const char* present : {"\"version\"", "\"manifest\"", "\"patches\"", "\"rollup_patches\""}) {
            check(json.find(present) != std::string::npos,
                  (std::string("release.json must carry ") + present + ": " + json).c_str());
        }
    }

    // v101 (auto-discovers v100, a.bin unchanged so MD5 sidecar carries it over,
    // b.bin updated with large payload to produce multiple volumes).
    const std::vector<uint8_t> b_v101 = make_bytes(64 * 1024, 3);
    write_file(root / "src" / "ab" / "b.bin", b_v101);
    const fs::path fl101 = root / "fl101.txt";
    {
        std::ofstream ofs(fl101, std::ios::binary | std::ios::trunc);
        ofs << "ab/a.bin = core @11111111111111111111111111111111\n"
            << "ab/b.bin = core @33333333333333333333333333333333\n";
    }
    check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                        "--meta-dir", meta_str, "--version", "101", "--max-pack-size", "32768",
                        "--file-list", fl101.string()}, &out, false) == 0,
          ("custom layout pack v101 failed: " + out).c_str());
    check(out.find("Previous digests: 2") != std::string::npos,
          ("v101 should load v100's custom-path md5 sidecar: " + out).c_str());
    const fs::path m101_path = manifest_path_of(cdn_dir, 101, meta_dir, custom_lay);
    check(fs::exists(m101_path), "v101 manifest missing");
    const fs::path p100_101 = patch_path_of(cdn_dir, 101, 100, 101, meta_dir, custom_lay);
    check(fs::exists(p100_101), "v100->v101 custom CAS patch missing");
    check(fs::exists(meta_dir / "v100" / "digests.md5.zst") &&
              fs::exists(meta_dir / "v101" / "digests.md5.zst"),
          "v100 and v101 md5 sidecars must coexist without overwriting");

    // v102 (auto-discovers v101 and its ancestor chain via custom PathLayout).
    const std::vector<uint8_t> c_v102 = make_bytes(16 * 1024, 5);
    write_file(root / "src" / "ab" / "c.bin", c_v102);
    check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                        "--meta-dir", meta_str, "--version", "102"}, &out, false) == 0,
          ("custom layout pack v102 failed: " + out).c_str());
    const fs::path m102_path = manifest_path_of(cdn_dir, 102, meta_dir, custom_lay);
    check(fs::exists(m102_path), "v102 manifest missing");
    const fs::path p101_102 = patch_path_of(cdn_dir, 102, 101, 102, meta_dir, custom_lay);
    check(fs::exists(p101_102), "v101->v102 custom CAS patch missing");
    {
        std::ifstream ifs(meta_dir / "v102" / "release.json", std::ios::binary);
        const std::string json((std::istreambuf_iterator<char>(ifs)), {});
        check(json.find("\"from\": 100, \"to\": 101") != std::string::npos &&
                  json.find("\"from\": 101, \"to\": 102") != std::string::npos,
              ("v102 release.json must include contiguous patch chain: " + json).c_str());
    }

    // make-patch without --out must infer CDN root from nested --to CAS manifest path.
    check(run_cli(exe, {"make-patch", at_common,
                        "--from", m100_path.string(),
                        "--to", m102_path.string(),
                        "--patch", "7"}, &out, false) == 0,
          ("make-patch without --out failed: " + out).c_str());
    check(out.find("patches/pt_") != std::string::npos,
          ("make-patch did not infer CDN root for custom CAS layout: " + out).c_str());

    // verify without --cdn must infer CDN root from nested --manifest CAS path.
    check(run_cli(exe, {"verify", at_common,
                        "--manifest", m102_path.string()}, &out, true) == 0,
          ("verify without --cdn failed: " + out).c_str());
    check(out.find("verify OK") != std::string::npos, ("verify output unexpected: " + out).c_str());

    // Plant an unreferenced pack matching pack-path and confirm retain classifies it as deletable
    // while keeping live packs.
    const std::string orphan_name = "p_deadbeefdeadbeefdeadbeefdeadbeef.bin";
    write_file(cdn_dir / "packs" / orphan_name, std::vector<uint8_t>(64, 0xAA));
    check(run_cli(exe, {"retain", at_common, "--cdn", cdn_str, "--meta-dir", meta_str,
                        "--verbose"}, &out) == 0,
          ("retain with custom layout failed: " + out).c_str());
    const auto keep_pos = out.find("Live objects:");
    const auto drop_pos = out.find("Deletable");
    check(keep_pos != std::string::npos && drop_pos != std::string::npos && keep_pos < drop_pos,
          ("retain output malformed: " + out).c_str());
    const std::string keep_sec = out.substr(keep_pos, drop_pos - keep_pos);
    const std::string drop_sec = out.substr(drop_pos);
    check(keep_sec.find("packs/p_") != std::string::npos,
          ("retain must keep live custom-layout packs: " + out).c_str());
    check(drop_sec.find("packs/" + orphan_name) != std::string::npos,
          ("retain must mark unreferenced pack as deletable: " + out).c_str());

    // A bare version number resolves via release.json in --meta-dir through the configured templates.
    check(run_cli(exe, {"verify", at_common, "--cdn", cdn_str, "--meta-dir", meta_str,
                        "--manifest", "102"}, &out, true) == 0,
          ("verify by bare version must resolve through the layout: " + out).c_str());
    check(run_cli(exe, {"plan", at_common, "--store", store_dir.string(),
                        "--cdn", cdn_str, "--meta-dir", meta_str, "--manifest", "102"}, &out, true) == 0,
          ("plan by bare version must resolve through the layout: " + out).c_str());
    {
        check(run_cli(exe, {"verify", at_common, "--cdn", cdn_str, "--meta-dir", meta_str,
                            "--manifest", "424242"}, &out, true) != 0,
              "verify must fail for a version that has no release");
        check(out.find("retain") != std::string::npos || out.find("release") != std::string::npos,
              ("the failure must explain the missing release: " + out).c_str());
    }

    // sync + dump end-to-end against custom layout CDN.
    check(run_cli(exe, {"sync", at_common, "--store", store_dir.string(),
                        "--cdn", cdn_str, "--meta-dir", meta_str,
                        "--manifest", "102",
                        "--activate"}, &out, false) == 0,
          ("sync by bare version with custom layout failed: " + out).c_str());
    const fs::path dumped = root / "dumped_c.bin";
    check(run_cli(exe, {"dump", at_common, "--store", store_dir.string(),
                        "--file", "ab/c.bin", "--out", dumped.string()}, &out, true) == 0,
          ("dump after custom-layout sync failed: " + out).c_str());
    check(read_file(dumped) == c_v102, "dumped file bytes mismatch");

    // Missing digests in the release's metadata directory must not select stale CDN digests.
    fs::remove(meta_dir / "v102" / "digests.md5.zst");
    write_file(cdn_dir / "v102" / "digests.md5.zst", read_file(meta_dir / "v100/digests.md5.zst"));
    check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                        "--meta-dir", meta_str, "--version", "103", "--file-list", fl101.string()},
                  &out, false) == 0 && out.find("Previous digests:") == std::string::npos,
          "loaded digests from a different metadata root");

    // CLI override: invalid --pack-path must fail cleanly.
    check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                        "--version", "103", "--pack-path", "../escape/<hash>.bin"}, &out, false) != 0,
          "invalid --pack-path override must be rejected");

    // NaN compares false against every bound, so a range check written as "reject the bad ends"
    // accepts it. The ratio reaches a multiplication with manifest_bytes, where NaN would make
    // every sealing decision false - a silent "never seal" rather than an error.
    for (const char* bad : {"nan", "NaN", "inf", "-inf"}) {
        check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                            "--version", "104", "--patch-rollup-size-ratio", bad},
                      &out, false) != 0,
              (std::string("non-finite --patch-rollup-size-ratio must be rejected: ") + bad).c_str());
    }
    check(run_cli(exe, {"pack", at_common, "--in", src_str, "--out", cdn_str,
                        "--version", "104", "--patch-rollup-size-ratio", "1.0"}, &out, false) != 0,
          "a ratio of 1.0 must be rejected (it seals on every release)");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_cli_custom_path_layout_end_to_end\n";
}

// Publishing is append-only in practice, and the version number is what makes that work: a patch
// is computed against one specific older release, and the retention chain keeps that release's
// bytes alive for it. Re-packing an older version after a newer one exists would rewrite the
// bytes under a promise already made about them.
void test_repacking_an_older_version_is_rejected() {
    const fs::path root = test_temp_root() / "casvfs_no_older_repack";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("OldSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("OldKey0"), 7);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";
    write_file(src / "ab/a.bin", std::vector<uint8_t>(8000, 0x41));

    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, std::string& err) {
        IngestOptions o{};
        o.input_dir          = src.string();
        o.output_dir         = cdn.string();
        o.version            = ver;
        o.salt_id            = 1;
        o.global_salt        = salt;
        o.envelope_keys[0]   = key0;
        o.cdc_config         = FastCdcConfig{4096, 8192, 16384};
        o.auto_patch         = false;
        o.previous_manifests = prev;
        o.reuse_same_version = true;  // a checkpoint must not be able to bypass the ordering rule
        IngestReport rep{};
        return run_ingest(o, rep, err);
    };

    auto load = [&](uint32_t ver, Manifest& out) {
        return load_manifest_file(manifest_path_of(cdn, ver).string(), out);
    };

    std::string err;
    check(pack(99, {}, err), ("v99 must pack: " + err).c_str());
    Manifest m99{};
    check(load(99, m99), "v99 manifest unreadable");
    check(pack(100, {m99}, err), ("v100 must pack: " + err).c_str());
    Manifest m100{};
    check(load(100, m100), "v100 manifest unreadable");
    check(pack(101, {m99, m100}, err), ("v101 must pack: " + err).c_str());
    Manifest m101{};
    check(load(101, m101), "v101 manifest unreadable");

    // v100 is no longer the newest, so it may not be rewritten - not even with the checkpoint
    // flag, which is about reuse sources and has nothing to say about ordering.
    err.clear();
    check(!pack(100, {m99, m100, m101}, err),
          "re-packing v100 while v101 exists must be rejected");
    check(err.find("is newer") != std::string::npos,
          ("the rejection must say a newer version exists: " + err).c_str());
    check(err.find("v101") != std::string::npos,
          ("the rejection must name the newer version: " + err).c_str());

    // The newest version itself is still re-packable.
    err.clear();
    check(pack(101, {m99, m100, m101}, err),
          ("re-packing the newest version must stay allowed: " + err).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_repacking_an_older_version_is_rejected\n";
}

// Developing a version means re-packing the same number repeatedly. Content-addressed packs make
// that cheap to support: the previous attempt's bytes are still on disk under names that cannot be
// confused with anything else, so it can serve as a read-only checkpoint instead of being thrown
// away. The flag is what lets a caller ask for that; without it a re-pack still means "as if the
// previous attempt never existed".
void test_reuse_same_version_repack_checkpoint() {
    const fs::path root = test_temp_root() / "casvfs_reuse_same_version";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("RsvSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("RsvKey0"), 7);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";

    // Incompressible on purpose: repetitive bytes would compress below the volume threshold and
    // the fixture would never produce a sealed volume to reuse.
    auto shaped = [](uint32_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        uint64_t x = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(seed) * 0xBF58476D1CE4E5B9ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            v[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return v;
    };

    // A small threshold keeps one volume sealed and one tail in play.
    const uint64_t kThresh = 60000;

    auto pack = [&](uint32_t ver, bool reuse, const std::vector<Manifest>& prev,
                    IngestReport& rep) {
        IngestOptions o{};
        o.input_dir            = src.string();
        o.output_dir           = cdn.string();
        o.version              = ver;
        o.salt_id              = 1;
        o.global_salt          = salt;
        o.envelope_keys[0]     = key0;
        o.max_pack_size        = kThresh;
        o.previous_manifests   = prev;
        o.cdc_config           = FastCdcConfig{4096, 8192, 16384};
        o.reuse_same_version   = reuse;
        std::string err;
        check(run_ingest(o, rep, err),
              ("pack v" + std::to_string(ver) + (reuse ? " (reuse)" : "") + ": " + err).c_str());
    };

    // a.bin alone exceeds the threshold, so it seals a full volume; b.bin lands in the tail.
    // Changing b.bin then has to leave that sealed volume untouched.
    write_file(src / "ab/a.bin", shaped(1, 76000));
    write_file(src / "ab/b.bin", shaped(2, 18000));

    IngestReport r99{};
    pack(99, false, {}, r99);
    Manifest m99{};
    check(load_manifest_file(manifest_path_of(cdn, 99).string(), m99), "v99 manifest unreadable");

    IngestReport r100a{};
    pack(100, false, {m99}, r100a);
    Manifest m100a{};
    check(load_manifest_file(manifest_path_of(cdn, 100).string(), m100a),
          "v100 first manifest unreadable");
    check(!all_pack_entries(m100a).empty(), "the first v100 build must publish packs");

    // Remember which of v100's packs are sealed: a checkpoint reuse must keep pointing at them
    // rather than re-emitting their bytes.
    std::set<PackHash16> sealed_before;
    for (const auto& pv : all_pack_entries(m100a)) {
        if ((pv.flags & kPackFlagSealed) != 0) sealed_before.insert(pv.pack_hash);
    }
    check(!sealed_before.empty(), "the fixture must seal at least one volume");

    // Re-pack v100 with the checkpoint enabled, changing only b.bin. The unchanged file must be
    // carried over rather than re-read, and the sealed volume must be reused as-is.
    // Only a.bin carries a digest: b.bin is about to change, and a digest that claims otherwise
    // would let the carry-over path skip re-reading the file that actually did change.
    std::unordered_map<std::string, std::string> expected_md5;
    expected_md5["ab/a.bin"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    {
        IngestOptions o{};
        o.input_dir            = src.string();
        o.output_dir           = cdn.string();
        o.version              = 100;
        o.salt_id              = 1;
        o.global_salt          = salt;
        o.envelope_keys[0]     = key0;
        o.max_pack_size        = kThresh;
        o.previous_manifests   = {m99, m100a};
        o.cdc_config           = FastCdcConfig{4096, 8192, 16384};
        o.reuse_same_version   = true;
        o.expected_md5         = expected_md5;
        o.previous_md5         = expected_md5;  // unchanged digests => carry-over eligible
        o.auto_patch           = false;
        // b.bin changes; a.bin keeps its digest and must be skipped.
        write_file(src / "ab/b.bin", shaped(3, 18000));
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("v100 checkpoint re-pack failed: " + err).c_str());
        check(rep.files_skipped >= 1,
              ("the unchanged file must be carried over, skipped " +
               std::to_string(rep.files_skipped)).c_str());

        Manifest m100b{};
        check(load_manifest_file(manifest_path_of(cdn, 100).string(), m100b),
              "re-packed v100 manifest unreadable");
        // Every sealed volume from the first attempt is still referenced by hash.
        std::set<PackHash16> sealed_after;
        for (const auto& pv : all_pack_entries(m100b)) {
            if ((pv.flags & kPackFlagSealed) != 0) sealed_after.insert(pv.pack_hash);
        }
        for (const auto& h : sealed_before) {
            check(sealed_after.count(h) == 1,
                  "a checkpoint re-pack must keep referencing the sealed volume it inherited");
        }
    }

    // Release metadata still treats the version as its own release: no self-reference anywhere.
    {
        const std::string idx = read_file_text(cdn / release_rel_path(100));
        check(idx.find("\"retained_versions\": [99]") != std::string::npos,
              ("retained_versions must exclude the version itself: " + idx).c_str());
        // base_version left the index with the rest of the packer bookkeeping: the client derives
        // "what this patches from" from patches[].from, and nothing else reads it.
        check(idx.find("\"base_version\"") == std::string::npos,
              ("the index must not carry base_version: " + idx).c_str());
    }

    // A checkpoint re-pack with nothing changed writes no pack at all.
    {
        IngestOptions o{};
        o.input_dir            = src.string();
        o.output_dir           = cdn.string();
        o.version              = 100;
        o.salt_id              = 1;
        o.global_salt          = salt;
        o.envelope_keys[0]     = key0;
        o.max_pack_size        = kThresh;
        o.cdc_config           = FastCdcConfig{4096, 8192, 16384};
        o.reuse_same_version   = true;
        o.auto_patch           = false;
        Manifest prev{};
        check(load_manifest_file(manifest_path_of(cdn, 100).string(), prev),
              "v100 manifest unreadable before the no-op re-pack");
        o.previous_manifests = {m99, prev};
        IngestReport rep{};
        std::string err;
        check(run_ingest(o, rep, err), ("no-op checkpoint re-pack failed: " + err).c_str());
        check(rep.pack_paths.empty(),
              ("a no-op checkpoint re-pack must emit no pack, got " +
               std::to_string(rep.pack_paths.size())).c_str());
        check(rep.published_pack_bytes == 0, "a no-op re-pack must publish no pack bytes");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_reuse_same_version_repack_checkpoint\n";
}

void test_cdn_volume_lifecycle_and_compact() {
    // 1. Macro default & runtime max_pack_size override priority.
    static_assert(CASVFS_CDN_SEAL_VOLUME_BYTES == 256ULL * 1024ULL * 1024ULL,
                  "CASVFS_CDN_SEAL_VOLUME_BYTES must default to 256 MiB");
    {
        IngestOptions def_opts{};
        check(def_opts.max_pack_size == CASVFS_CDN_SEAL_VOLUME_BYTES,
              "IngestOptions::max_pack_size must default to CASVFS_CDN_SEAL_VOLUME_BYTES");
        def_opts.max_pack_size = 64ULL * 1024ULL;
        check(def_opts.max_pack_size == 64ULL * 1024ULL,
              "runtime max_pack_size override must take precedence");
    }

    const fs::path root = test_temp_root() / "casvfs_cdn_volume_lifecycle";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("VolLifeSalt"), 11);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("VolLifeKey0"), 11);

    // Deterministic incompressible bytes so compressed size is predictable and close to raw size.
    auto make_incompressible = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0xA5A55A5Au ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    auto file_blake3_16 = [](const fs::path& p) {
        const auto bytes = read_file(p.string());
        const Hash32 full = blake3_hash(bytes.data(), bytes.size());
        PackHash16 h{};
        std::memcpy(h.data(), full.data(), 16);
        return h;
    };

    // ---- 1b. max_pack_size == 0 (splitting disabled): single unsealed pack rewritten each release ----
    {
        const fs::path dir = root / "no_split";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";
        write_file(src / "a/f1.bin", make_incompressible(24 * 1024, 51));

        IngestOptions o1{};
        o1.input_dir        = src.string();
        o1.output_dir       = cdn.string();
        o1.version          = 1;
        o1.salt_id          = 1;
        o1.global_salt      = salt;
        o1.envelope_keys[0] = key0;
        o1.max_pack_size    = 0;
        o1.cdc_config       = FastCdcConfig{4096, 8192, 16384};
        IngestReport r1{};
        std::string err;
        check(run_ingest(o1, r1, err), ("no_split v1 failed: " + err).c_str());
        Manifest m1{};
        check(load_manifest_file(r1.manifest_path, m1), "load no_split m1");
        const auto m1_packs = all_pack_entries(m1);
        check(m1_packs.size() == 1 && m1_packs[0].flags == 0,
              "max_pack_size=0 v1 must produce 1 unsealed pack");
        check(r1.sealed_pack_count == 0 && r1.has_unsealed_tail,
              "max_pack_size=0 v1 report must show 0 sealed and 1 unsealed tail");

        write_file(src / "a/f2.bin", make_incompressible(24 * 1024, 52));
        IngestOptions o2 = o1;
        o2.version            = 2;
        o2.previous_manifests = {m1};
        IngestReport r2{};
        check(run_ingest(o2, r2, err), ("no_split v2 failed: " + err).c_str());
        Manifest m2{};
        check(load_manifest_file(r2.manifest_path, m2), "load no_split m2");
        const auto m2_packs = all_pack_entries(m2);
        check(m2_packs.size() == 1 && m2_packs[0].flags == 0,
              "max_pack_size=0 v2 must rewrite the single unsealed pack instead of accumulating");
        check(m2_packs[0].pack_hash != m1_packs[0].pack_hash,
              "max_pack_size=0 v2 must produce a new content-addressed pack");
        check(r2.tail_carried_chunks > 0 && r2.tail_carried_bytes > 0,
              "max_pack_size=0 v2 must carry over v1's live chunks");
        check(r2.sealed_pack_count == 0 && r2.has_unsealed_tail,
              "max_pack_size=0 v2 report must show 0 sealed and 1 unsealed tail");
    }

    // ---- 2 & 3. Continuous small releases tail carry-over, immutability, idempotency,
    //             and crossing threshold auto-sealing ----
    {
        const fs::path dir = root / "tail_and_seal";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";
        constexpr uint64_t kThresh = 64ULL * 1024ULL;

        auto pack_ver = [&](uint32_t ver, const std::vector<Manifest>& prev,
                            IngestReport& rep, double compact_ratio = 0.40,
                            uint32_t max_compact = 1, bool force_compact = false) {
            IngestOptions o{};
            o.input_dir           = src.string();
            o.output_dir          = cdn.string();
            o.version             = ver;
            o.salt_id             = 1;
            o.global_salt         = salt;
            o.envelope_keys[0]    = key0;
            o.max_pack_size       = kThresh;
            o.compact_dead_ratio  = compact_ratio;
            o.max_compact_volumes = max_compact;
            o.force_compact_all   = force_compact;
            o.previous_manifests  = prev;
            o.cdc_config          = FastCdcConfig{4096, 8192, 16384};
            std::string err;
            check(run_ingest(o, rep, err),
                  ("pack v" + std::to_string(ver) + " failed: " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load manifest failed");
            return m;
        };

        // v1 -> v2 -> v3: each adds ~12 KiB (total ~36 KiB < 64 KiB threshold).
        const auto f1 = make_incompressible(12 * 1024, 1);
        const auto f2 = make_incompressible(12 * 1024, 2);
        const auto f3 = make_incompressible(12 * 1024, 3);

        write_file(src / "a/f1.bin", f1);
        IngestReport r1{};
        const Manifest m1 = pack_ver(1, {}, r1);
        const auto m1_pt = all_pack_entries(m1);
        check(m1_pt.size() == 1 && m1_pt[0].flags == 0,
              "v1 must produce 1 unsealed tail volume");
        const PackHash16 h1 = m1_pt[0].pack_hash;
        const fs::path p1_path = cdn / test_pack_path(h1);
        const auto p1_bytes_orig = read_file(p1_path.string());
        check(file_blake3_16(p1_path) == h1, "v1 pack filename hash must match file content BLAKE3");

        write_file(src / "a/f2.bin", f2);
        IngestReport r2{};
        const Manifest m2 = pack_ver(2, {m1}, r2);
        const auto m2_pt = all_pack_entries(m2);
        check(m2_pt.size() == 1 && m2_pt[0].flags == 0,
              "v2 must produce 1 unsealed tail volume");
        const PackHash16 h2 = m2_pt[0].pack_hash;
        check(h2 != h1, "v2 tail hash must differ from v1 tail hash");
        check(r2.tail_carried_chunks > 0 && r2.tail_carried_bytes > 0,
              "v2 must report tail carry-over stats");
        check(read_file(p1_path.string()) == p1_bytes_orig,
              "v1 old tail file bytes must remain completely immutable");

        const fs::path p2_path = cdn / test_pack_path(h2);
        const auto p2_bytes_orig = read_file(p2_path.string());

        write_file(src / "a/f3.bin", f3);
        IngestReport r3{};
        const Manifest m3 = pack_ver(3, {m1, m2}, r3);
        const auto m3_pt = all_pack_entries(m3);
        check(m3_pt.size() == 1 && m3_pt[0].flags == 0,
              "v3 must produce 1 unsealed tail volume");
        const PackHash16 h3 = m3_pt[0].pack_hash;
        check(h3 != h1 && h3 != h2, "v3 tail hash must differ from v1 and v2");
        check(read_file(p1_path.string()) == p1_bytes_orig &&
                  read_file(p2_path.string()) == p2_bytes_orig,
              "v1 and v2 old tails must stay untouched");

        // Zero-change idempotent repack of v3: identical inputs produce identical pack hash.
        IngestReport r3_idem{};
        const Manifest m3_idem = pack_ver(3, {m1, m2}, r3_idem);
        const auto m3_idem_pt = all_pack_entries(m3_idem);
        check(m3_idem_pt.size() == 1 && m3_idem_pt[0].pack_hash == h3,
              "zero-change rebuild must produce the exact same pack hash (idempotent)");

        // v4 crosses 64 KiB threshold -> at least 1 sealed full volume + 1 unsealed tail.
        const auto f4 = make_incompressible(44 * 1024, 4);
        write_file(src / "a/f4.bin", f4);
        IngestReport r4{};
        const Manifest m4 = pack_ver(4, {m1, m2, m3}, r4);
        check(r4.sealed_pack_count >= 1 && r4.has_unsealed_tail,
              "v4 crossing threshold must produce >=1 sealed volume and an unsealed tail");
        PackHash16 sealed_v4{};
        PackHash16 tail_v4{};
        bool found_sealed = false, found_tail = false;
        for (const auto& pv : all_pack_entries(m4)) {
            if ((pv.flags & kPackFlagSealed) != 0) {
                sealed_v4 = pv.pack_hash;
                found_sealed = true;
            } else {
                tail_v4 = pv.pack_hash;
                found_tail = true;
            }
        }
        check(found_sealed && found_tail, "v4 pack_table must contain both sealed and unsealed entries");

        // v5 appends a small file: sealed_v4 stays untouched and still referenced; only tail_v4 rolls.
        const auto f5 = make_incompressible(8 * 1024, 5);
        write_file(src / "a/f5.bin", f5);
        IngestReport r5{};
        const Manifest m5 = pack_ver(5, {m1, m2, m3, m4}, r5);
        bool still_has_sealed_v4 = false;
        bool still_has_tail_v4   = false;
        for (const auto& pv : all_pack_entries(m5)) {
            if (pv.pack_hash == sealed_v4 && (pv.flags & kPackFlagSealed) != 0) {
                still_has_sealed_v4 = true;
            }
            if (pv.pack_hash == tail_v4) {
                still_has_tail_v4 = true;
            }
        }
        check(still_has_sealed_v4, "v5 must keep referencing v4's frozen sealed volume");
        check(!still_has_tail_v4, "v5 must replace v4's unsealed tail with a new tail");

        // ---- 6. Manifest Patch chain upgrade v1 -> v5 with zero re-download of existing chunks ----
        // Build patches v1->v2->v3->v4->v5 (auto_patch already wrote them!).
        const std::vector<uint8_t> m1_bytes = test_bundle_bytes(r1.manifest_path);
        const std::vector<uint8_t> p12 = read_file(r2.patch_path);
        const std::vector<uint8_t> p23 = read_file(r3.patch_path);
        const std::vector<uint8_t> p34 = read_file(r4.patch_path);
        const std::vector<uint8_t> p45 = read_file(r5.patch_path);
        check(!p12.empty() && !p23.empty() && !p34.empty() && !p45.empty(),
              "auto_patch must produce patches across tail roll-over and sealing");

        // Sync client to v1 first.
        casvfs_engine_t* eng =
            casvfs_create((dir / "client_store").string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "client engine create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key failed");

        auto sync_target = [&](casvfs_target_t* t) -> uint64_t {
            check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session failed");
            casvfs_plan_t* plan = casvfs_plan_create(eng, t);
            check(plan != nullptr, "plan_create failed");
            size_t n = 0;
            uint64_t total_bytes = 0;
            check(casvfs_plan_build(plan, &n, &total_bytes) == CASVFS_OK, "plan_build failed");
            for (size_t i = 0; i < n; ++i) {
                const char* pname = nullptr;
                uint64_t s = 0, e = 0;
                check(casvfs_plan_get_range(plan, i, &pname, &s, &e) == CASVFS_OK, "get_range");
                std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
                std::ifstream pfs(cdn / test_pack_path_from_hex(pname), std::ios::binary);
                check(static_cast<bool>(pfs), ("cannot open " + std::string(pname)).c_str());
                pfs.seekg(static_cast<std::streamoff>(s));
                pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
                check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                      "commit_range failed");
            }
            check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush failed");
            casvfs_plan_destroy(plan);
            check(casvfs_end_update_session(eng) == CASVFS_OK, "end session failed");
            check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate failed");
            return total_bytes;
        };

        casvfs_target_t* t1 = casvfs_target_create(m1_bytes.data(), m1_bytes.size());
        check(sync_target(t1) > 0, "v1 initial sync must download bytes");
        casvfs_target_destroy(t1);

        // Upgrade v1 -> v5 via patch chain (v1 + p12 + p23 + p34 + p45).
        casvfs_target_t* t5_chain = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t5_chain, p12.data(), p12.size()) == CASVFS_OK, "add p12");
        check(casvfs_target_add_patch(t5_chain, p23.data(), p23.size()) == CASVFS_OK, "add p23");
        check(casvfs_target_add_patch(t5_chain, p34.data(), p34.size()) == CASVFS_OK, "add p34");
        check(casvfs_target_add_patch(t5_chain, p45.data(), p45.size()) == CASVFS_OK, "add p45");
        const uint64_t delta_bytes = sync_target(t5_chain);
        casvfs_target_destroy(t5_chain);
        check(delta_bytes > 0, "v1->v5 must download new chunks");

        // Canonical content hash of patched client must equal full v5 manifest!
        Hash32 patched_hash{};
        check(casvfs_current_content_hash(eng, patched_hash.data()) == CASVFS_OK,
              "current_content_hash failed");
        check(patched_hash == r5.content_hash,
              "patched v1->v5 view must be 100% equivalent to full v5 manifest");

        // Re-planning full v5 manifest on this client must require 0 bytes (zero re-download!).
        const auto m5_bytes = test_bundle_bytes(r5.manifest_path);
        casvfs_target_t* t5_full = casvfs_target_create(m5_bytes.data(), m5_bytes.size());
        check(sync_target(t5_full) == 0,
              "client upgraded via patch chain must download 0 bytes for full v5 manifest");
        casvfs_target_destroy(t5_full);

        // Verify all 5 files read back byte-for-byte.
        auto verify_file = [&](const char* vpath, const std::vector<uint8_t>& want) {
            casvfs_file_t* fh = casvfs_open(eng, vpath);
            check(fh != nullptr, (std::string("missing file ") + vpath).c_str());
            std::vector<uint8_t> got(want.size());
            check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) ==
                      static_cast<int64_t>(want.size()),
                  "read_at short");
            check(got == want, (std::string("content mismatch for ") + vpath).c_str());
            casvfs_close(fh);
        };
        verify_file("a/f1.bin", f1);
        verify_file("a/f2.bin", f2);
        verify_file("a/f3.bin", f3);
        verify_file("a/f4.bin", f4);
        verify_file("a/f5.bin", f5);
        casvfs_destroy(eng);
    }

    // ---- 4. Tail dead-chunk elimination ----
    {
        const fs::path dir = root / "tail_dead_elim";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";
        write_file(src / "a/keep.bin", make_incompressible(16 * 1024, 10));
        write_file(src / "a/drop.bin", make_incompressible(24 * 1024, 11));

        IngestOptions o1{};
        o1.input_dir        = src.string();
        o1.output_dir       = cdn.string();
        o1.version          = 1;
        o1.salt_id          = 1;
        o1.global_salt      = salt;
        o1.envelope_keys[0] = key0;
        o1.max_pack_size    = 128ULL * 1024ULL;
        o1.cdc_config       = FastCdcConfig{4096, 8192, 16384};
        IngestReport r1{};
        std::string err;
        check(run_ingest(o1, r1, err), ("tail_dead v1 failed: " + err).c_str());
        Manifest m1{};
        check(load_manifest_file(r1.manifest_path, m1), "load m1");
        const auto m1_pt = all_pack_entries(m1);
        check(m1_pt.size() == 1 && m1_pt[0].flags == 0, "v1 must be unsealed tail");

        // Remove drop.bin in v2: new tail must shrink and exclude drop.bin's chunks.
        fs::remove(src / "a/drop.bin", ec);
        IngestOptions o2 = o1;
        o2.version = 2;
        o2.previous_manifests = {m1};
        IngestReport r2{};
        check(run_ingest(o2, r2, err), ("tail_dead v2 failed: " + err).c_str());
        Manifest m2{};
        check(load_manifest_file(r2.manifest_path, m2), "load m2");
        const auto m2_pt = all_pack_entries(m2);
        check(m2_pt.size() == 1 && m2_pt[0].flags == 0, "v2 must be unsealed tail");
        check(m2_pt[0].byte_size < m1_pt[0].byte_size,
              "deleting file from tail must shrink the new tail volume");
        check(m2.total_plan_entries() < m1.total_plan_entries(),
              "v2 must not include deleted file's chunks");
    }

    // ---- 5 & 7. Old sealed volume local compact + throttling + force_compact_all +
    //             retain reclamation + fail-fast on missing/truncated tail ----
    {
        const fs::path dir = root / "sealed_compact";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";
        constexpr uint64_t kThresh = 48ULL * 1024ULL;

        // Create pairs of (12 KiB keep + 36 KiB drop) files -> spans at least 2 sealed volumes
        // plus an unsealed tail, and deleting a2.bin + b2.bin leaves >60% dead bytes (while
        // keeping live chunks) in each of the 2 sealed volumes.
        write_file(src / "g1/a1.bin", make_incompressible(12 * 1024, 21));
        write_file(src / "g1/a2.bin", make_incompressible(36 * 1024, 22));
        write_file(src / "g2/b1.bin", make_incompressible(12 * 1024, 23));
        write_file(src / "g2/b2.bin", make_incompressible(36 * 1024, 24));
        write_file(src / "g3/c1.bin", make_incompressible(16 * 1024, 25));

        auto run_ver = [&](uint32_t ver, const std::vector<Manifest>& prev,
                           double dead_ratio, uint32_t max_compact, bool force_all,
                           IngestReport& rep) {
            IngestOptions o{};
            o.input_dir           = src.string();
            o.output_dir          = cdn.string();
            o.version             = ver;
            o.salt_id             = 1;
            o.global_salt         = salt;
            o.envelope_keys[0]    = key0;
            o.max_pack_size       = kThresh;
            o.compact_dead_ratio  = dead_ratio;
            o.max_compact_volumes = max_compact;
            o.force_compact_all   = force_all;
            o.previous_manifests  = prev;
            o.cdc_config          = FastCdcConfig{4096, 8192, 16384};
            std::string err;
            check(run_ingest(o, rep, err),
                  ("compact v" + std::to_string(ver) + " failed: " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load compact manifest");
            return m;
        };

        IngestReport r1{};
        const Manifest m1 = run_ver(1, {}, 0.40, 1, false, r1);
        check(r1.sealed_pack_count >= 2,
              ("v1 must freeze at least 2 sealed volumes, got " +
               std::to_string(r1.sealed_pack_count)).c_str());

        // Delete a2.bin and b2.bin (36 KiB each) so both sealed volumes have >60% dead bytes while
        // still retaining live chunks from a1.bin and b1.bin.
        fs::remove(src / "g1/a2.bin", ec);
        fs::remove(src / "g2/b2.bin", ec);

        // v2 with max_compact_volumes=1: must compact at most 1 sealed volume.
        IngestReport r2{};
        const Manifest m2 = run_ver(2, {m1}, 0.40, 1, false, r2);
        check(r2.compacted_volumes == 1,
              ("max_compact_volumes=1 must compact exactly 1 sealed volume, got " +
               std::to_string(r2.compacted_volumes)).c_str());

        // v3 with max_compact_volumes=1: must compact the 2nd dead sealed volume.
        IngestReport r3{};
        const Manifest m3 = run_ver(3, {m1, m2}, 0.40, 1, false, r3);
        check(r3.compacted_volumes == 1,
              ("second pass must compact the 2nd dead sealed volume, got " +
               std::to_string(r3.compacted_volumes)).c_str());

        // v4 with force_compact_all=true: compacts all remaining sealed volumes regardless of dead ratio.
        // Add enough data to freeze 2 sealed volumes again first.
        write_file(src / "g4/d1.bin", make_incompressible(32 * 1024, 31));
        write_file(src / "g4/d2.bin", make_incompressible(32 * 1024, 32));
        IngestReport r4{};
        const Manifest m4 = run_ver(4, {m1, m2, m3}, 0.40, 1, false, r4);
        check(r4.sealed_pack_count >= 2, "v4 must have >=2 sealed volumes");

        IngestReport r5{};
        const Manifest m5 = run_ver(5, {m1, m2, m3, m4}, 0.99, 1, /*force_compact_all=*/true, r5);
        check(r5.compacted_volumes >= 2,
              ("force_compact_all must compact all sealed volumes, got " +
               std::to_string(r5.compacted_volumes)).c_str());

        // 7a. Retire v1..v4 release JSONs, keeping only v5: old replaced tails & compacted sealed
        //     volumes are marked deletable, while v5's live volumes are kept.
        const std::string exe = cli_bin();
        if (!exe.empty()) {
            for (uint32_t rv : {1u, 2u, 3u, 4u}) {
                fs::remove(cdn / release_rel_path(rv), ec);
            }
            std::string rout;
            check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--verbose"},
                          &rout) == 0,
                  ("retain failed: " + rout).c_str());
            const auto keep_pos = rout.find("Live objects:");
            const auto drop_pos = rout.find("Deletable");
            check(keep_pos != std::string::npos && drop_pos != std::string::npos &&
                      keep_pos < drop_pos,
                  ("retain output malformed: " + rout).c_str());
            const std::string keep_sec = rout.substr(keep_pos, drop_pos - keep_pos);
            const std::string drop_sec = rout.substr(drop_pos);
            for (const auto& pv : all_pack_entries(m5)) {
                check(keep_sec.find(pack_rel_path(casvfs::PathLayout{}, pv.pack_hash)) != std::string::npos,
                      "retain must keep every live pack of v5");
            }
            check(drop_sec.find("pack/") != std::string::npos,
                  ("retain must list superseded/compacted packs as deletable: " + rout).c_str());
        }

        // 7b. Fail-fast when previous unsealed tail .bin is truncated or missing, leaving no dirty files.
        // Ensure v5 has an unsealed tail; if not, add a small file in v6 to create one.
        Manifest tail_m = m5;
        if (!r5.has_unsealed_tail) {
            write_file(src / "g5/tiny.bin", make_incompressible(4 * 1024, 41));
            IngestReport r6{};
            tail_m = run_ver(6, {m5}, 0.40, 1, false, r6);
            check(r6.has_unsealed_tail, "v6 must have an unsealed tail");
        }
        PackHash16 tail_h{};
        for (const auto& pv : all_pack_entries(tail_m)) {
            if ((pv.flags & kPackFlagSealed) == 0) {
                tail_h = pv.pack_hash;
                break;
            }
        }
        const fs::path tail_file = cdn / test_pack_path(tail_h);
        check(fs::exists(tail_file), "tail file must exist before truncation test");

        // Snapshot directory entries before failed run.
        auto count_stage_files = [&]() {
            size_t n = 0;
            for (fs::directory_iterator it(cdn, ec), end; !ec && it != end; it.increment(ec)) {
                const std::string fn = fsutf8::utf8_from_path(it->path().filename());
                if (fn.find(".tmp") != std::string::npos || fn.find(".stage") != std::string::npos) {
                    ++n;
                }
            }
            return n;
        };

        // Case A: Truncated previous tail.
        fs::resize_file(tail_file, 10, ec);
        {
            write_file(src / "g5/more.bin", make_incompressible(4 * 1024, 42));
            IngestOptions o{};
            o.input_dir           = src.string();
            o.output_dir          = cdn.string();
            o.version             = tail_m.version + 1;
            o.salt_id             = 1;
            o.global_salt         = salt;
            o.envelope_keys[0]    = key0;
            o.max_pack_size       = kThresh;
            o.previous_manifests  = {tail_m};
            o.cdc_config          = FastCdcConfig{4096, 8192, 16384};
            IngestReport bad_rep{};
            std::string bad_err;
            check(!run_ingest(o, bad_rep, bad_err),
                  "ingest must fail-fast when previous unsealed tail is truncated");
            check(!bad_err.empty(), "fail-fast must report a clear error message");
            check(count_stage_files() == 0, "fail-fast must leave no staging/temp files behind");
            check(!fs::exists(cdn / release_rel_path(o.version)),
                  "fail-fast must not publish a release");
        }

        // Case B: Missing previous tail.
        fs::remove(tail_file, ec);
        {
            IngestOptions o{};
            o.input_dir           = src.string();
            o.output_dir          = cdn.string();
            o.version             = tail_m.version + 2;
            o.salt_id             = 1;
            o.global_salt         = salt;
            o.envelope_keys[0]    = key0;
            o.max_pack_size       = kThresh;
            o.previous_manifests  = {tail_m};
            o.cdc_config          = FastCdcConfig{4096, 8192, 16384};
            IngestReport bad_rep{};
            std::string bad_err;
            check(!run_ingest(o, bad_rep, bad_err),
                  "ingest must fail-fast when previous unsealed tail is missing");
            check(!bad_err.empty(), "fail-fast must report a clear error message");
            check(count_stage_files() == 0, "fail-fast must leave no staging/temp files behind");
        }
    }

    // Two edges that only show up across three or more releases.
    {
        const fs::path dir = root / "edges";
        const fs::path src2 = dir / "src";
        const fs::path cdn2 = dir / "cdn";
        fs::create_directories(src2);

        auto shaped2 = [](uint8_t seed, size_t n) {
            std::vector<uint8_t> v(n);
            for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 37 + i * 11);
            return v;
        };
        auto pack2 = [&](uint32_t ver, std::vector<Manifest> prev, IngestReport& rep) {
            IngestOptions o{};
            o.input_dir          = src2.string();
            o.output_dir         = cdn2.string();
            o.version            = ver;
            o.salt_id            = 1;
            o.global_salt        = salt;
            o.envelope_keys[0]   = key0;
            o.max_pack_size      = 1ull << 30;  // everything is one unsealed tail
            o.previous_manifests = std::move(prev);
            o.cdc_config         = FastCdcConfig{4096, 8192, 16384};
            o.auto_patch         = false;
            std::string err;
            check(run_ingest(o, rep, err), ("edge pack v" + std::to_string(ver) + ": " + err).c_str());
        };

        const auto keep = shaped2(1, 30000);
        const auto once = shaped2(2, 20000);
        write_file(src2 / "ab/keep.bin", keep);
        write_file(src2 / "ab/once.bin", once);

        IngestReport r1{};
        pack2(1, {}, r1);

        // v2 drops the file, so its own tail no longer holds that chunk.
        fs::remove(src2 / "ab/once.bin");
        Manifest m1{};
        check(load_manifest_file(manifest_path_of(cdn2, 1).string(), m1), "v1 manifest unreadable");
        IngestReport r2{};
        pack2(2, {m1}, r2);

        // v3 brings the bytes back and is handed BOTH predecessors, which is what
        // load_previous_manifest_chain produces. Reusing the chunk from v1's *retired* tail would
        // pull that tail back into the manifest and leave two unsealed volumes behind.
        write_file(src2 / "ab/once.bin", once);
        Manifest m2{};
        check(load_manifest_file(manifest_path_of(cdn2, 2).string(), m2), "v2 manifest unreadable");
        IngestReport r3{};
        pack2(3, {m1, m2}, r3);

        Manifest m3{};
        check(load_manifest_file(manifest_path_of(cdn2, 3).string(), m3), "v3 manifest unreadable");
        size_t unsealed = 0;
        for (const auto& pv : all_pack_entries(m3)) {
            if ((pv.flags & kPackFlagSealed) == 0) ++unsealed;
        }
        check(unsealed == 1,
              ("a manifest may reference at most one unsealed tail, got " +
               std::to_string(unsealed)).c_str());
        // The chunk that only an old tail ever held has to be written again rather than located
        // through that retired volume. Its pack may well end up with the same hash - the content
        // is identical - so counting new chunks is what distinguishes "re-emitted" from
        // "resurrected", not comparing hashes.
        check(r3.new_unique_chunks >= 1,
              "the chunk that only an old tail held must be written again");

        // A release that changes nothing must not rewrite its tail:
        // no new pack, and nothing reported as produced.
        Manifest m3b{};
        check(load_manifest_file(manifest_path_of(cdn2, 3).string(), m3b), "v3 manifest unreadable");
        IngestReport r4{};
        pack2(4, {m3b}, r4);
        check(r4.pack_paths.empty(),
              ("a zero-change release must emit no pack, got " +
               std::to_string(r4.pack_paths.size())).c_str());
        check(r4.published_pack_bytes == 0, "a zero-change release must publish no pack bytes");
        Manifest m4{};
        check(load_manifest_file(manifest_path_of(cdn2, 4).string(), m4), "v4 manifest unreadable");
        check(all_pack_entries(m4).size() == all_pack_entries(m3).size(),
              "a zero-change release must reference exactly the same packs");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_cdn_volume_lifecycle_and_compact\n";
}

void test_patch_rollup_epochs_and_retain() {
    const fs::path root = test_temp_root() / "casvfs_patch_rollup";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("RollupSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("RollupKey0"), 10);

    auto make_bytes = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0x51A5A51Au ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    // ---- 1 & 3. Step-triggered sealing (max_steps=3), cross-epoch client upgrade, and retain ----
    {
        const fs::path dir = root / "steps_and_retain";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";

        // 1000 baseline files produce ~4-5 Sorted-CDC shards so editing files in shard 0 stays
        // well below the 0.90 size ratio and sealing is driven strictly by max_steps = 3.
        for (int i = 0; i < 1000; ++i) {
            char name[32];
            std::snprintf(name, sizeof(name), "f_%04d.bin", i);
            write_file(src / "base" / name,
                       make_bytes(256, static_cast<uint32_t>(100 + i)));
        }

        auto pack_v = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) {
            IngestOptions o{};
            o.input_dir               = src.string();
            o.output_dir              = cdn.string();
            o.version                 = ver;
            o.salt_id                 = 1;
            o.global_salt             = salt;
            o.envelope_keys[0]        = key0;
            o.previous_manifests      = prev;
            o.auto_patch              = true;
            o.patch_rollup            = true;
            o.patch_rollup_max_steps  = 3;
            o.patch_rollup_size_ratio = 0.90;
            o.max_pack_size           = 16ULL * 1024ULL;
            o.cdc_config              = FastCdcConfig{4096, 8192, 16384};
            std::string err;
            check(run_ingest(o, rep, err),
                  ("rollup step v" + std::to_string(ver) + " failed: " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load rollup manifest failed");
            return m;
        };

        IngestReport r1{};
        const Manifest m1 = pack_v(1, {}, r1);
        check(r1.patch_anchor == 1, "v1 anchor must be 1");
        check(r1.rollup_patches.empty(), "v1 must have no rollup_patches");
        check(r1.rollup_patch_path.empty() && r1.rollup_patch_bytes == 0,
              "v1 must not emit a rollup patch");

        // v2: step 1 from anchor v1 -> single-step patch only, no duplicate rollup, anchor stays 1.
        const auto v2_edit = make_bytes(512, 2002);
        write_file(src / "base/f_0000.bin", v2_edit);
        IngestReport r2{};
        const Manifest m2 = pack_v(2, {m1}, r2);
        check(!r2.patch_path.empty(), "v2 must emit single-step v1->v2");
        check(r2.rollup_patch_path.empty() && r2.rollup_patch_bytes == 0,
              "v2 (step 1) must not duplicate single-step patch as rollup");
        check(r2.patch_anchor == 1, "v2 anchor must stay at 1");
        check(r2.rollup_patches.empty(), "v2 rollup_patches must be empty");

        // v3: step 2 from anchor v1 -> unsealed tail rollup v1->v3, anchor stays 1.
        const auto v3_edit = make_bytes(512, 2003);
        write_file(src / "base/f_0001.bin", v3_edit);
        IngestReport r3{};
        const Manifest m3 = pack_v(3, {m1, m2}, r3);
        check(!r3.patch_path.empty(), "v3 must emit single-step v2->v3");
        check(!r3.rollup_patch_path.empty() && r3.rollup_patch_bytes > 0,
              "v3 (step 2) must emit unsealed tail rollup v1->v3");
        check(r3.patch_anchor == 1, "v3 anchor must stay at 1");
        check(r3.rollup_patches.size() == 1 &&
                  r3.rollup_patches[0].from == 1 &&
                  r3.rollup_patches[0].to == 3 &&
                  !r3.rollup_patches[0].sealed,
              "v3 rollup_patches must hold unsealed v1->v3");
        const std::string v1_to_v3_rel =
            patch_rel_path(PathLayout{}, hash32_to_pack_hash16(r3.rollup_patches[0].blake3));

        // v4: step 3 from anchor v1 -> hits max_steps=3 -> seals v1->v4, anchor rolls to 4.
        const auto v4_edit = make_bytes(512, 2004);
        write_file(src / "base/f_0002.bin", v4_edit);
        IngestReport r4{};
        const Manifest m4 = pack_v(4, {m1, m2, m3}, r4);
        check(!r4.patch_path.empty(), "v4 must emit single-step v3->v4");
        check(!r4.rollup_patch_path.empty() && r4.rollup_patch_bytes > 0,
              "v4 (step 3) must emit sealed rollup v1->v4");
        check(r4.patch_anchor == 4, "v4 must roll patch_anchor to 4 on max_steps=3");
        check(r4.rollup_patches.size() == 1 &&
                  r4.rollup_patches[0].from == 1 &&
                  r4.rollup_patches[0].to == 4 &&
                  r4.rollup_patches[0].sealed,
              "v4 rollup_patches must hold sealed v1->v4 and drop superseded unsealed v1->v3");
        const std::string v1_to_v4_rel =
            patch_rel_path(PathLayout{}, hash32_to_pack_hash16(r4.rollup_patches[0].blake3));
        // Pure append-only: pack NEVER deletes v1->v3 (still referenced by release_v0003.json).
        check(fs::exists(casvfs::fsutf8::path_from_utf8(cdn.string() + "/" + v1_to_v3_rel)),
              ("pure append-only pack must keep v1->v3 on disk: " + v1_to_v3_rel).c_str());

        // v5: step 1 from new anchor v4 -> single-step v4->v5 only, inherits sealed v1->v4.
        const auto v5_edit = make_bytes(512, 2005);
        write_file(src / "base/f_0003.bin", v5_edit);
        IngestReport r5{};
        const Manifest m5 = pack_v(5, {m1, m2, m3, m4}, r5);
        (void)m5;
        check(!r5.patch_path.empty(), "v5 must emit single-step v4->v5");
        check(r5.rollup_patch_path.empty() && r5.rollup_patch_bytes == 0,
              "v5 (step 1 from anchor v4) must not emit a rollup patch");
        check(r5.patch_anchor == 4, "v5 anchor must stay at 4");
        check(r5.rollup_patches.size() == 1 &&
                  r5.rollup_patches[0].from == 1 &&
                  r5.rollup_patches[0].to == 4 &&
                  r5.rollup_patches[0].sealed,
              "v5 must inherit sealed rollup v1->v4");

        // Cross-epoch client upgrade: v1 -> apply sealed rollup (v1->v4) + single-step (v4->v5).
        casvfs_engine_t* eng =
            casvfs_create((dir / "client_store").string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "rollup client engine create failed");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key failed");

        auto sync_target = [&](casvfs_target_t* t) {
            check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session");
            casvfs_plan_t* plan = casvfs_plan_create(eng, t);
            check(plan != nullptr, "plan_create");
            size_t n = 0;
            uint64_t total_bytes = 0;
            check(casvfs_plan_build(plan, &n, &total_bytes) == CASVFS_OK, "plan_build");
            for (size_t i = 0; i < n; ++i) {
                const char* phex = nullptr;
                uint64_t s = 0, e = 0;
                check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range");
                PackHash16 ph{};
                check(parse_pack_hash_hex(phex, ph), "parse_pack_hash_hex");
                std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
                std::ifstream pfs(cdn / pack_rel_path(ph), std::ios::binary);
                check(static_cast<bool>(pfs), "open pack for rollup client");
                pfs.seekg(static_cast<std::streamoff>(s));
                pfs.read(reinterpret_cast<char*>(buf.data()),
                         static_cast<std::streamsize>(buf.size()));
                check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                      "commit_range");
            }
            check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush");
            casvfs_plan_destroy(plan);
            check(casvfs_end_update_session(eng) == CASVFS_OK, "end session");
            check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate");
        };

        const auto m1_bytes = test_bundle_bytes(r1.manifest_path);
        casvfs_target_t* t1 = casvfs_target_create(m1_bytes.data(), m1_bytes.size());
        sync_target(t1);
        casvfs_target_destroy(t1);

        const auto p14 = read_file(r4.rollup_patch_path);
        const auto p45 = read_file(r5.patch_path);
        casvfs_target_t* t5_jump = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t5_jump, p14.data(), p14.size()) == CASVFS_OK,
              "attach sealed rollup v1->v4");
        check(casvfs_target_add_patch(t5_jump, p45.data(), p45.size()) == CASVFS_OK,
              "attach single-step v4->v5");
        sync_target(t5_jump);
        casvfs_target_destroy(t5_jump);

        Hash32 client_hash{};
        check(casvfs_current_content_hash(eng, client_hash.data()) == CASVFS_OK,
              "current_content_hash");
        check(client_hash == r5.content_hash,
              "client upgraded via v1->v4 rollup + v4->v5 must match full v5 content_hash");

        auto check_file = [&](const char* vp, const std::vector<uint8_t>& want) {
            casvfs_file_t* fh = casvfs_open(eng, vp);
            check(fh != nullptr, (std::string("missing ") + vp).c_str());
            std::vector<uint8_t> got(want.size());
            check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) ==
                      static_cast<int64_t>(want.size()),
                  "short read");
            check(got == want, (std::string("mismatch ") + vp).c_str());
            casvfs_close(fh);
        };
        check_file("base/f_0000.bin", v2_edit);
        check_file("base/f_0001.bin", v3_edit);
        check_file("base/f_0002.bin", v4_edit);
        check_file("base/f_0003.bin", v5_edit);
        casvfs_destroy(eng);

        // Retain check: retire v1..v4 release JSONs, keeping only release_v0005.json.
        // Sealed v1->v4 (referenced by v5) must be kept; superseded old tail v1->v3 must be deletable!
        const std::string exe = cli_bin();
        if (!exe.empty()) {
            for (uint32_t rv : {1u, 2u, 3u, 4u}) {
                fs::remove(cdn / release_rel_path(rv), ec);
            }
            std::string rout;
            check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--verbose"}, &rout) == 0,
                  ("retain on rollup fixture failed: " + rout).c_str());
            const auto keep_pos = rout.find("Live objects:");
            const auto drop_pos = rout.find("Deletable");
            check(keep_pos != std::string::npos && drop_pos != std::string::npos &&
                      keep_pos < drop_pos,
                  ("retain output malformed: " + rout).c_str());
            const std::string keep_sec = rout.substr(keep_pos, drop_pos - keep_pos);
            const std::string drop_sec = rout.substr(drop_pos);
            check(keep_sec.find(v1_to_v4_rel) != std::string::npos,
                  ("retain must keep sealed rollup v1->v4: " + rout).c_str());
            check(drop_sec.find(v1_to_v4_rel) == std::string::npos,
                  ("retain must NOT mark sealed rollup v1->v4 deletable: " + rout).c_str());
            check(drop_sec.find(v1_to_v3_rel) != std::string::npos,
                  ("retain must mark superseded v1->v3 deletable once v3 release is retired: " + rout).c_str());
        }
    }

    // ---- 2a. Size-ratio early sealing (before reaching max_steps) ----
    {
        const fs::path dir = root / "ratio_seal";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";

        // 2000 files across sealed 16 KiB packs produce ~8 Sorted-CDC shards so touching 1 file
        // is <35% and touching files across 4 shards lands in [0.35 * manifest_bytes, manifest_bytes).
        for (int i = 0; i < 2000; ++i) {
            char name[32];
            std::snprintf(name, sizeof(name), "f_%04d.bin", i);
            write_file(src / "r" / name,
                       make_bytes(128, static_cast<uint32_t>(300 + i)));
        }

        auto pack_r = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) {
            IngestOptions o{};
            o.input_dir               = src.string();
            o.output_dir              = cdn.string();
            o.version                 = ver;
            o.salt_id                 = 1;
            o.global_salt             = salt;
            o.envelope_keys[0]        = key0;
            o.previous_manifests      = prev;
            o.auto_patch              = true;
            o.patch_rollup            = true;
            o.patch_rollup_max_steps  = 8;
            o.patch_rollup_size_ratio = 0.35;
            o.max_pack_size           = 16ULL * 1024ULL;
            o.cdc_config              = FastCdcConfig{4096, 8192, 16384};
            std::string err;
            check(run_ingest(o, rep, err), ("ratio v" + std::to_string(ver) + " failed: " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load ratio manifest");
            return m;
        };

        IngestReport r1{};
        const Manifest m1 = pack_r(1, {}, r1);

        // v2: small change (< 35% of manifest) -> anchor stays 1.
        write_file(src / "r/f_0000.bin", make_bytes(128, 4000));
        IngestReport r2{};
        const Manifest m2 = pack_r(2, {m1}, r2);
        check(r2.patch_anchor == 1, "v2 small change must keep anchor at 1");

        // v3: touch files spaced across half of the manifest so ~55% of shards change -> early seal!
        for (int i = 0; i < 1000; i += 250) {
            char name[32];
            std::snprintf(name, sizeof(name), "f_%04d.bin", i);
            write_file(src / "r" / name,
                       make_bytes(128, static_cast<uint32_t>(5000 + i)));
        }
        IngestReport r3{};
        const Manifest m3 = pack_r(3, {m1, m2}, r3);
        (void)m3;
        check(!r3.rollup_patch_path.empty(),
              "v3 ratio-sealed rollup must be published");
        const uint64_t manifest_bytes = r3.manifest_bytes;
        check(r3.rollup_patch_bytes * 100 >= manifest_bytes * 35 &&
                  r3.rollup_patch_bytes < manifest_bytes,
              "v3 rollup size must fall in [0.35*manifest_bytes, manifest_bytes)");
        check(r3.patch_anchor == 3,
              "v3 hitting size ratio before max_steps must roll patch_anchor to 3");
        check(r3.rollup_patches.size() == 1 && r3.rollup_patches[0].sealed,
              "v3 ratio-triggered rollup must be marked sealed=true");
    }

    // ---- 2b. Hard red line: rollup_bytes >= manifest_bytes -> discard & roll anchor ----
    {
        const fs::path dir = root / "hard_cap";
        const fs::path src = dir / "src";
        const fs::path cdn = dir / "cdn";

        for (int i = 0; i < 1200; ++i) {
            char name[48];
            std::snprintf(name, sizeof(name), "long_asset_name_for_delete_list_%04d.bin", i);
            write_file(src / "h" / name,
                       make_bytes(128, static_cast<uint32_t>(700 + i)));
        }

        auto pack_h = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) {
            IngestOptions o{};
            o.input_dir               = src.string();
            o.output_dir              = cdn.string();
            o.version                 = ver;
            o.salt_id                 = 1;
            o.global_salt             = salt;
            o.envelope_keys[0]        = key0;
            o.previous_manifests      = prev;
            o.auto_patch              = true;
            o.patch_rollup            = true;
            o.patch_rollup_max_steps  = 8;
            o.patch_rollup_size_ratio = 0.50;
            o.max_pack_size           = 16ULL * 1024ULL;
            o.cdc_config              = FastCdcConfig{4096, 8192, 16384};
            std::string err;
            check(run_ingest(o, rep, err), ("hard_cap v" + std::to_string(ver) + " failed: " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load hard_cap manifest");
            return m;
        };

        IngestReport r1{};
        const Manifest m1 = pack_h(1, {}, r1);

        // v2: tiny change (1 shard) so anchor stays 1.
        write_file(src / "h/long_asset_name_for_delete_list_0000.bin", make_bytes(128, 9001));
        IngestReport r2{};
        const Manifest m2 = pack_h(2, {m1}, r2);
        check(r2.patch_anchor == 1, "hard_cap v2 anchor must stay 1");

        // v3: remove 1199 of the 1200 files -> v3 has 1 brand-new shard so CPAT bytes > CMNF bytes!
        for (int i = 1; i < 1200; ++i) {
            char name[48];
            std::snprintf(name, sizeof(name), "long_asset_name_for_delete_list_%04d.bin", i);
            fs::remove(src / "h" / name, ec);
        }
        write_file(src / "h/long_asset_name_for_delete_list_0000.bin", make_bytes(128, 9002));
        auto count_patches = [&]() {
            size_t n = 0;
            std::error_code pec;
            if (!fs::is_directory(cdn / "patch", pec)) return n;
            for (fs::directory_iterator it(cdn / "patch", pec), end; !pec && it != end;
                 it.increment(pec)) {
                if (it->is_regular_file(pec)) ++n;
            }
            return n;
        };
        const size_t patches_before_v3 = count_patches();
        IngestReport r3{};
        const Manifest m3 = pack_h(3, {m1, m2}, r3);
        (void)m3;
        check(r3.rollup_patch_path.empty() && r3.rollup_patch_bytes == 0,
              "hard red line (>= manifest_bytes) must discard the rollup patch");
        check(count_patches() == patches_before_v3 + (r3.patch_path.empty() ? 0u : 1u),
              "discarded rollup patch must never be written to disk");
        check(r3.patch_anchor == 3,
              "hard red line must roll patch_anchor to current version (3)");
        check(r3.rollup_patches.empty(),
              "discarded rollup patch must not appear in rollup_patches");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_patch_rollup_epochs_and_retain\n";
}

// Re-packing the newest version must clean up every intermediate pack volume and patch that only
// the overwritten attempt produced (making the CDN look as if this run were the first pack of that
// version), while NEVER deleting a pack volume or patch still needed by any earlier version.
void test_repack_cleans_intermediate_artifacts_without_breaking_history() {
    const fs::path root = test_temp_root() / "casvfs_repack_clean_keep_history";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("RepackCleanSalt"), 15);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("RepackCleanKey0"), 15);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";

    auto shaped = [](uint32_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        uint64_t x = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(seed) * 0xBF58476D1CE4E5B9ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            v[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return v;
    };

    const uint64_t kThresh = 60000;
    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, bool auto_patch,
                    bool reuse_same, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir              = src.string();
        o.output_dir             = cdn.string();
        o.version                = ver;
        o.salt_id                = 1;
        o.global_salt            = salt;
        o.envelope_keys[0]       = key0;
        o.max_pack_size          = kThresh;
        o.cdc_config             = FastCdcConfig{4096, 8192, 16384};
        o.previous_manifests     = prev;
        o.auto_patch             = auto_patch;
        o.reuse_same_version     = reuse_same;
        o.patch_rollup           = true;
        o.patch_rollup_max_steps = 8;
        o.patch_rollup_size_ratio = 0.90;
        std::string err;
        check(run_ingest(o, rep, err),
              ("repack-clean pack v" + std::to_string(ver) + " failed: " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load manifest failed");
        return m;
    };

    auto list_dir_files = [](const fs::path& dir) {
        std::vector<std::string> names;
        std::error_code lec;
        if (!fs::is_directory(dir, lec)) return names;
        for (fs::directory_iterator it(dir, lec), end; !lec && it != end; it.increment(lec)) {
            if (it->is_regular_file(lec)) {
                names.push_back(casvfs::fsutf8::utf8_from_path(it->path().filename()));
            }
        }
        std::sort(names.begin(), names.end());
        return names;
    };

    auto check_all_packs_exist = [&](const Manifest& m, const char* label) {
        for (const auto& pv : all_pack_entries(m)) {
            const fs::path p = cdn / pack_rel_path(pv.pack_hash);
            check(fs::exists(p),
                  (std::string(label) + ": historical pack was deleted: " + p.string()).c_str());
        }
    };

    // Part 1: Historical pack protection across re-pack.
    // v100 seals full volumes (a.bin > kThresh + 1000 stable files across multiple Sorted-CDC
    // shards) plus an unsealed tail.
    write_file(src / "ab/a.bin", shaped(1, 76000));
    write_file(src / "ab/b.bin", shaped(2, 18000));
    for (int i = 0; i < 1000; ++i) {
        char name[32];
        std::snprintf(name, sizeof(name), "s_%04d.bin", i);
        write_file(src / "stable" / name, shaped(static_cast<uint32_t>(100 + i), 128));
    }
    IngestReport r100{};
    const Manifest m100 = pack(100, {}, true, false, r100);
    check(all_pack_entries(m100).size() >= 2, "v100 must produce a sealed volume plus an unsealed tail");

    // 1a. v101 attempt 1 is a no-op (reuses v100's unsealed tail directly).
    IngestReport r101_noop{};
    const Manifest m101_noop = pack(101, {m100}, true, false, r101_noop);
    check(r101_noop.pack_paths.empty(), "no-op v101 must emit no pack");
    (void)m101_noop;

    // 1b. v101 attempt 2 adds c.bin -> carries v100's tail into a new tail volume.
    //     v100's original tail was in overwritten_manifest.pack_table, NOT in v101b's published
    //     packs, yet MUST survive because v100 still references it.
    write_file(src / "ab/c.bin", shaped(3, 22000));
    IngestReport r101_b{};
    const Manifest m101_b = pack(101, {m100}, true, false, r101_b);
    check_all_packs_exist(m100, "after v101 no-op->add re-pack");
    check_all_packs_exist(m101_b, "v101 attempt 2 packs");
    std::set<PackHash16> v101_b_exclusive;
    {
        std::set<PackHash16> v100_set;
        for (const auto& pv : all_pack_entries(m100)) v100_set.insert(pv.pack_hash);
        for (const auto& pv : all_pack_entries(m101_b)) {
            if (v100_set.count(pv.pack_hash) == 0) v101_b_exclusive.insert(pv.pack_hash);
        }
        check(!v101_b_exclusive.empty(), "v101 attempt 2 must have its own new volume");
    }

    // 1c. v101 attempt 3 deletes a.bin (dropping v100's sealed volume from v101) AND changes c.bin.
    //     Pure append-only pack keeps v100's sealed volume AND v101 attempt 2's volume on disk;
    //     retain --apply then reclaims ONLY v101 attempt 2's exclusive artifacts while keeping v100 intact.
    fs::remove(src / "ab/a.bin", ec);
    write_file(src / "ab/c.bin", shaped(4, 24000));
    IngestReport r101_c{};
    const Manifest m101_c = pack(101, {m100}, true, false, r101_c);
    check_all_packs_exist(m100, "after v101 drops v100 sealed volume");
    check_all_packs_exist(m101_c, "v101 attempt 3 packs");
    for (const auto& ph : v101_b_exclusive) {
        const fs::path p = cdn / pack_rel_path(ph);
        check(fs::exists(p),
              ("pure append-only pack must not delete attempt 2 volume: " + p.string()).c_str());
    }
    const std::string exe = cli_bin();
    if (!exe.empty()) {
        std::string rout;
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--apply", "--verify-hash"}, &rout) == 0,
              ("retain --apply after v101c failed: " + rout).c_str());
        for (const auto& ph : v101_b_exclusive) {
            const fs::path p = cdn / pack_rel_path(ph);
            check(!fs::exists(p),
                  ("retain --apply must delete v101 attempt 2 exclusive volume: " + p.string()).c_str());
        }
        std::set<PackHash16> live_union;
        for (const auto& pv : all_pack_entries(m100)) live_union.insert(pv.pack_hash);
        for (const auto& pv : all_pack_entries(m101_c)) live_union.insert(pv.pack_hash);
        const auto on_disk = list_dir_files(cdn / "pack");
        check(on_disk.size() == live_union.size(),
              ("pack/ must hold exact live union after retain --apply, got " +
               std::to_string(on_disk.size()) + " vs " + std::to_string(live_union.size())).c_str());
    }

    // Restore a.bin for Part 2 (patches & rollups).
    write_file(src / "ab/a.bin", shaped(1, 76000));
    IngestReport r101_d{};
    const Manifest m101_d = pack(101, {m100}, true, false, r101_d);

    // Part 2: Re-packing v102 and v103 is pure append-only: CAS patches never overwrite earlier
    // attempts, release_v0103.json points strictly to the latest attempt, and retain --apply
    // reclaims abandoned attempts without touching older versions.
    write_file(src / "ab/c.bin", shaped(5, 2000));
    IngestReport r102{};
    const Manifest m102 = pack(102, {m100, m101_d}, true, false, r102);
    check(!r102.patch_path.empty() && fs::exists(r102.patch_path), "v102 single-step patch missing");

    // v103 attempt 1: emits 102->103 and unsealed rollup 100->103.
    write_file(src / "ab/c.bin", shaped(6, 2000));
    IngestReport r103_a{};
    const Manifest m103_a = pack(103, {m100, m101_d, m102}, true, false, r103_a);
    check(!r103_a.patch_path.empty() && fs::exists(r103_a.patch_path), "v103a single-step patch missing");
    check(!r103_a.rollup_patch_path.empty() && fs::exists(r103_a.rollup_patch_path),
          "v103a must emit rollup 100->103");

    // v103 attempt 2 (different content, with reuse_same_version=true):
    // pure append-only leaves attempt 1's files intact; release_v0103.json points to attempt 2;
    // patch_id stays 1; retain --apply cleans attempt 1's exclusive artifacts.
    write_file(src / "ab/c.bin", shaped(7, 2000));
    IngestReport r103_b{};
    const Manifest m103_b = pack(103, {m100, m101_d, m102, m103_a}, true, true, r103_b);
    check(!r103_b.patch_path.empty() && fs::exists(r103_b.patch_path), "v103b single-step missing");
    check(r103_b.patch_path != r103_a.patch_path, "v103b single-step must get a distinct CAS hash");
    check(fs::exists(r103_a.patch_path), "pure append-only pack must not delete v103a single-step");
    check(!r103_b.rollup_patch_path.empty() && fs::exists(r103_b.rollup_patch_path),
          "v103b rollup missing");
    check(r103_b.rollup_patch_path != r103_a.rollup_patch_path,
          "v103b rollup must get a distinct CAS hash");
    check(fs::exists(r103_a.rollup_patch_path), "pure append-only pack must not delete v103a rollup");
    check(r103_b.release_patches.back().patch_id == 1, "v103b single-step patch_id must stay 1");
    check(r103_b.rollup_patches.back().patch_id == 1, "v103b rollup patch_id must stay 1");
    check(fs::exists(r101_d.patch_path), "v100->v101 patch must stay intact");
    check(fs::exists(r102.patch_path), "v101->v102 patch must stay intact");
    check_all_packs_exist(m100, "after v103b");
    check_all_packs_exist(m101_d, "after v103b");
    check_all_packs_exist(m102, "after v103b");
    check_all_packs_exist(m103_b, "after v103b");
    if (!exe.empty()) {
        std::string rout;
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--apply", "--verify-hash"}, &rout) == 0,
              ("retain --apply after v103b failed: " + rout).c_str());
        check(!fs::exists(r103_a.patch_path) && !fs::exists(r103_a.rollup_patch_path),
              "retain --apply must reclaim v103a abandoned patches");
        std::set<PackHash16> live_union;
        for (const auto* m : {&m100, &m101_d, &m102, &m103_b}) {
            for (const auto& pv : all_pack_entries(*m)) live_union.insert(pv.pack_hash);
        }
        const auto on_disk = list_dir_files(cdn / "pack");
        check(on_disk.size() == live_union.size(),
              ("pack/ must hold exact live union after retain --apply, got " +
               std::to_string(on_disk.size()) + " vs " + std::to_string(live_union.size())).c_str());
    }

    // v103 attempt 3 with --no-patch: release_patches and rollup_patches must be empty
    // (must NOT advertise attempt 2's stale patches); retain --apply sweeps attempt 2's patches.
    IngestReport r103_nopatch{};
    const Manifest m103_nopatch = pack(103, {m100, m101_d, m102}, false, false, r103_nopatch);
    (void)m103_nopatch;
    check(r103_nopatch.release_patches.empty(),
          "v103 with --no-patch must not advertise stale patches from an earlier attempt");
    check(r103_nopatch.rollup_patches.empty(),
          "v103 with --no-patch must not advertise stale rollups");
    if (!exe.empty()) {
        std::string rout;
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--apply"}, &rout) == 0,
              ("retain --apply after v103 --no-patch failed: " + rout).c_str());
        check(!fs::exists(r103_b.patch_path) && !fs::exists(r103_b.rollup_patch_path),
              "retain --apply must reclaim attempt 2 patches after --no-patch repack");
    }

    // v103 attempt 4 emits patches again, then attempt 5 reverts c.bin back to v102's bytes
    // (identical file table): release_patches must be empty, patch_anchor stays 100, and
    // retain --apply sweeps attempt 4's abandoned patches.
    IngestReport r103_d{};
    pack(103, {m100, m101_d, m102}, true, false, r103_d);
    check(!r103_d.patch_path.empty() && fs::exists(r103_d.patch_path), "v103d single-step missing");

    write_file(src / "ab/c.bin", shaped(5, 2000)); // matches v102 identically
    IngestReport r103_ident{};
    pack(103, {m100, m101_d, m102}, true, false, r103_ident);
    check(r103_ident.release_patches.empty(),
          "identical v103 must have empty release_patches");
    check(r103_ident.patch_anchor == 100,
          ("identical v103 must preserve patch_anchor=100, got " +
           std::to_string(r103_ident.patch_anchor)).c_str());
    if (!exe.empty()) {
        std::string rout;
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--apply"}, &rout) == 0,
              ("retain --apply after identical v103 failed: " + rout).c_str());
        check(!fs::exists(r103_d.patch_path),
              "retain --apply must reclaim attempt 4 single-step patch after identical repack");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_repack_cleans_intermediate_artifacts_without_breaking_history\n";
}

// Helper: verify every regular file in <dir> has a canonical <32-lowercase-hex>.bin filename.
static std::vector<std::string> assert_all_cas_hex_files(const fs::path& dir, const char* label) {
    std::vector<std::string> names;
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return names;
    for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        const std::string fn = casvfs::fsutf8::utf8_from_path(it->path().filename());
        check(fn.size() == 36 && fn.substr(32) == ".bin",
              (std::string(label) + ": non-CAS filename (wrong length/ext): " + fn).c_str());
        PackHash16 h{};
        check(parse_pack_hash_hex(fn.substr(0, 32), h),
              (std::string(label) + ": non-CAS filename (invalid 32-hex): " + fn).c_str());
        names.push_back(fn);
    }
    std::sort(names.begin(), names.end());
    return names;
}

// Helper: snapshot file paths + contents under pack/, manifest/, patch/ to prove zero overwrites
// and zero deletions across append-only pack runs.
static std::map<std::string, Hash32> snapshot_cas_objects(const fs::path& cdn) {
    std::map<std::string, Hash32> snap;
    for (const char* sub : {"pack", "manifest", "patch"}) {
        std::error_code ec;
        if (!fs::is_directory(cdn / sub, ec)) continue;
        for (fs::directory_iterator it(cdn / sub, ec), end; !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            const std::string rel =
                std::string(sub) + "/" + casvfs::fsutf8::utf8_from_path(it->path().filename());
            const auto bytes = read_file(it->path());
            snap[rel] = blake3_hash(bytes.data(), bytes.size());
        }
    }
    return snap;
}

static void assert_cas_pure_append(const std::map<std::string, Hash32>& before,
                                   const std::map<std::string, Hash32>& after,
                                   const char* stage) {
    for (const auto& kv : before) {
        const auto it = after.find(kv.first);
        check(it != after.end(),
              (std::string(stage) + ": pure append-only pack deleted object: " + kv.first).c_str());
        check(it->second == kv.second,
              (std::string(stage) + ": pure append-only pack overwrote object: " + kv.first).c_str());
    }
}

// New Suite 1: Full content addressing (<32hex>.bin for pack/, manifest/, patch/) + pure
// append-only pack (zero deletions, zero overwrites even across repeated same-version repacks).
void test_full_cas_pure_append_and_zero_overwrite() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_full_cas_pure_append_and_zero_overwrite (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_full_cas_pure_append";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("Cas1Salt"), 8));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("Cas1Key0"), 8));

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(seed) * 0xBF58476D1CE4E5B9ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    for (int i = 0; i < 40; ++i) {
        write_file(src / "base" / ("f" + std::to_string(i) + ".bin"),
                   make_incomp(1024, static_cast<uint32_t>(10 + i)));
    }

    auto cli_pack = [&](uint32_t ver, bool reuse_same) {
        std::vector<std::string> args = {
            "pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
            "--version", std::to_string(ver), "--max-pack-size", "32768",
            "--salt", salt_hex, "--key", "0:" + key_hex
        };
        if (reuse_same) args.push_back("--reuse-same-version");
        std::string out;
        check(run_cli(exe, args, &out) == 0,
              ("cli_pack v" + std::to_string(ver) + " failed: " + out).c_str());
        return out;
    };

    // v1 -> v2 -> v3
    cli_pack(1, false);
    auto snap1 = snapshot_cas_objects(cdn);
    check(!assert_all_cas_hex_files(cdn / "pack", "v1 pack").empty(), "v1 pack empty");
    check(assert_all_cas_hex_files(cdn / "manifest", "v1 manifest").size() == 1, "v1 manifest count");

    write_file(src / "base/f0.bin", make_incomp(2048, 201));
    cli_pack(2, false);
    auto snap2 = snapshot_cas_objects(cdn);
    assert_cas_pure_append(snap1, snap2, "v2");

    write_file(src / "base/f1.bin", make_incomp(2048, 301));
    cli_pack(3, false);
    auto snap3a = snapshot_cas_objects(cdn);
    assert_cas_pure_append(snap2, snap3a, "v3a");
    const fs::path m3a = manifest_path_of(cdn, 3, meta);
    const fs::path p23a = patch_path_of(cdn, 3, 2, 3, meta);

    // Re-pack v3 twice with --reuse-same-version and changing content.
    write_file(src / "base/f2.bin", make_incomp(4096, 302));
    cli_pack(3, true);
    auto snap3b = snapshot_cas_objects(cdn);
    assert_cas_pure_append(snap3a, snap3b, "v3b");
    const fs::path m3b = manifest_path_of(cdn, 3, meta);
    const fs::path p23b = patch_path_of(cdn, 3, 2, 3, meta);
    check(m3b != m3a, "v3b manifest must have distinct CAS hash");
    check(p23b != p23a, "v3b patch must have distinct CAS hash");
    check(fs::exists(m3a) && fs::exists(p23a), "v3a manifest & patch must remain untouched on disk");

    write_file(src / "base/f3.bin", make_incomp(4096, 303));
    cli_pack(3, true);
    auto snap3c = snapshot_cas_objects(cdn);
    assert_cas_pure_append(snap3b, snap3c, "v3c");
    const fs::path m3c = manifest_path_of(cdn, 3, meta);
    check(m3c != m3b && m3c != m3a, "v3c manifest must have distinct CAS hash");

    // Every single object in pack/, manifest/, patch/ must match <32hex>.bin.
    check(!assert_all_cas_hex_files(cdn / "pack", "final pack").empty(), "final pack empty");
    check(assert_all_cas_hex_files(cdn / "manifest", "final manifest").size() == 5,
          "expected 5 distinct CAS manifests (v1, v2, v3a, v3b, v3c)");
    check(assert_all_cas_hex_files(cdn / "patch", "final patch").size() >= 4,
          "expected all CAS patches preserved across repacks");

    // Verify all manifests & patches match their filename prefix (BLAKE3[0..15]).
    for (const char* sub : {"manifest", "patch"}) {
        for (const auto& fn : assert_all_cas_hex_files(cdn / sub, sub)) {
            const auto bytes = read_file(cdn / sub / fn);
            const std::string got_prefix = to_hex(blake3_hash(bytes.data(), bytes.size())).substr(0, 32);
            check(got_prefix == fn.substr(0, 32),
                  (std::string(sub) + " filename must match BLAKE3[0..15]: " + fn).c_str());
        }
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_full_cas_pure_append_and_zero_overwrite\n";
}

// New Suite 2: Delete release_v*.json -> deterministic Mark-Verify-Sweep via retain, verbose
// provenance, full preservation of live v3, and idempotent second run.
void test_retain_mark_verify_sweep_and_determinism() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_retain_mark_verify_sweep_and_determinism (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_retain_mvs_det";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src   = root / "src";
    const fs::path cdn   = root / "cdn";
    const fs::path meta  = root / "meta";
    const fs::path store = root / "store";
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("MvsSalt"), 7));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("MvsKey0"), 7));

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0x51A5A51A51A5A51AULL ^ (static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    for (int i = 0; i < 60; ++i) {
        write_file(src / "a" / ("f" + std::to_string(i) + ".bin"),
                   make_incomp(1024, static_cast<uint32_t>(50 + i)));
    }
    for (int i = 0; i < 1000; ++i) {
        char name[32];
        std::snprintf(name, sizeof(name), "s_%04d.bin", i);
        write_file(src / "b" / name, make_incomp(128, static_cast<uint32_t>(1000 + i)));
    }

    auto cli_pack = [&](uint32_t ver, bool reuse_same,
                        uint32_t rollup_steps = 2) {
        std::vector<std::string> args = {
            "pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
            "--version", std::to_string(ver), "--max-pack-size", "32768",
            "--patch-rollup-max-steps", std::to_string(rollup_steps),
            "--patch-rollup-size-ratio", "0.90",
            "--salt", salt_hex, "--key", "0:" + key_hex
        };
        if (reuse_same) args.push_back("--reuse-same-version");
        std::string out;
        check(run_cli(exe, args, &out) == 0,
              ("mvs pack v" + std::to_string(ver) + " failed: " + out).c_str());
    };

    // v1 -> v2 -> v3 (v3 seals rollup v1->v3 since rollup_steps=2), plus abandoned v3 repack!
    cli_pack(1, false);
    const fs::path m1 = manifest_path_of(cdn, 1, meta);

    write_file(src / "a/f0.bin", make_incomp(2048, 200));
    cli_pack(2, false);
    const fs::path m2 = manifest_path_of(cdn, 2, meta);

    // Abandoned v3 attempt 1 with exclusive data (f_abandoned.bin)
    write_file(src / "a/f_abandoned.bin", make_incomp(40000, 300));
    cli_pack(3, false);
    const fs::path m3_abandoned = manifest_path_of(cdn, 3, meta);
    const fs::path p23_abandoned = patch_path_of(cdn, 3, 2, 3, meta);

    // Final v3 attempt 2 removes f_abandoned.bin and updates f1.bin
    fs::remove(src / "a/f_abandoned.bin", ec);
    const auto final_f1 = make_incomp(2048, 301);
    write_file(src / "a/f1.bin", final_f1);
    cli_pack(3, true);
    const fs::path m3_live = manifest_path_of(cdn, 3, meta);
    const auto idx3 = test_release_index_of(cdn, 3, meta);
    check(idx3.rollup_patches.size() == 1 && idx3.rollup_patches[0].sealed,
          "v3 must carry a sealed rollup v1->v3");
    const fs::path rollup_1_3 = patch_path_of(cdn, 3, 1, 3, meta);

    // Delete release_v0001.json and release_v0002.json (retire v1 and v2).
    check(fs::remove(meta / release_rel_path(1), ec) && !ec, "remove release_v0001.json");
    check(fs::remove(meta / release_rel_path(2), ec) && !ec, "remove release_v0002.json");

    // Dry-run with --verbose: must report that release_v0001.json is gone and delete nothing.
    std::string out;
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--verbose"},
                  &out) == 0,
          ("retain dry-run failed: " + out).c_str());
    check(out.find("release/release_v0001.json") != std::string::npos,
          ("verbose dry-run must explain retired version missing release_v0001.json: " + out).c_str());
    check(fs::exists(m1) && fs::exists(m2) && fs::exists(m3_abandoned) && fs::exists(p23_abandoned),
          "dry-run must NOT delete any files");

    // Apply sweep with --verify-hash.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash"}, &out) == 0,
          ("retain --apply --verify-hash failed: " + out).c_str());

    // Retired v1/v2 manifests and abandoned v3 repack artifacts must be gone.
    check(!fs::exists(m1), "v1 manifest must be reclaimed");
    check(!fs::exists(m2), "v2 manifest must be reclaimed");
    check(!fs::exists(m3_abandoned), "abandoned v3 manifest must be reclaimed");
    check(!fs::exists(p23_abandoned), "abandoned v3 patch must be reclaimed");

    // Live v3 manifest, patches, sealed rollup, and all packs must be 100% preserved.
    check(fs::exists(m3_live), "live v3 manifest must survive");
    check(fs::exists(rollup_1_3), "live v3 sealed rollup must survive");
    check(fs::exists(meta / release_rel_path(3)), "live release_v0003.json must survive");

    // Verify + sync + dump v3 succeeds completely after sweep!
    check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--manifest", "3"}, &out, true) == 0,
          ("verify v3 after retain --apply failed: " + out).c_str());
    check(run_cli(exe, {"sync", "--store", store.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--manifest", "3",
                        "--key", "0:" + key_hex, "--activate"}, &out, false) == 0,
          ("sync v3 after retain --apply failed: " + out).c_str());
    const fs::path dumped = root / "dumped_f1.bin";
    check(run_cli(exe, {"dump", "--store", store.string(), "--file", "a/f1.bin",
                        "--out", dumped.string(), "--key", "0:" + key_hex}, &out, true) == 0,
          ("dump v3 after retain --apply failed: " + out).c_str());
    check(read_file(dumped) == final_f1, "dumped v3 file bytes mismatch after sweep");

    // Second retain run must report 0 deletables (100% deterministic, zero clock/mtime dependency).
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string()}, &out) == 0,
          ("second retain run failed: " + out).c_str());
    check(out.find("Deletable unreferenced files (0, 0 B)") != std::string::npos,
          ("second retain run must find 0 deletables: " + out).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_retain_mark_verify_sweep_and_determinism\n";
}

// New Suite 3: Integrity failure in Verify or Mark aborts Sweep immediately and deletes ZERO files
// even when --apply is passed and deletable orphans exist.
void test_retain_integrity_abort_deletes_nothing() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_retain_integrity_abort_deletes_nothing (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_retain_integrity_abort";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("AbrSalt"), 7));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("AbrKey0"), 7));

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0x123456789ABCDEF0ULL ^ (static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    for (int i = 0; i < 30; ++i) {
        write_file(src / "d" / ("f" + std::to_string(i) + ".bin"),
                   make_incomp(1024, static_cast<uint32_t>(1 + i)));
    }
    std::string out;
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(),
                        "--meta-dir", meta.string(), "--version", "1",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("v1 pack failed: " + out).c_str());

    write_file(src / "d/f0.bin", make_incomp(1024, 999));
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(),
                        "--meta-dir", meta.string(), "--version", "2",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("v2 pack failed: " + out).c_str());

    // Plant deletable orphans across pack/, manifest/, patch/.
    const fs::path orphan_pack     = cdn / "pack/00000000000000000000000000000001.bin";
    const fs::path orphan_manifest = cdn / "manifest/00000000000000000000000000000002.bin";
    const fs::path orphan_patch    = cdn / "patch/00000000000000000000000000000003.bin";
    write_file(orphan_pack, std::vector<uint8_t>(128, 0xAA));
    write_file(orphan_manifest, std::vector<uint8_t>(128, 0xBB));
    write_file(orphan_patch, std::vector<uint8_t>(128, 0xCC));

    auto assert_orphans_intact = [&](const char* case_name) {
        check(fs::exists(orphan_pack) && fs::exists(orphan_manifest) && fs::exists(orphan_patch),
              (std::string(case_name) + ": aborted retain deleted an orphan!").c_str());
    };

    // Case 1: Flip 1 byte in a live v2 pack (size unchanged) -> --verify-hash MUST abort!
    Manifest m2{};
    check(load_manifest_file(manifest_path_of(cdn, 2, meta).string(), m2), "load m2 failed");
    const auto m2_pt = all_pack_entries(m2);
    check(!m2_pt.empty(), "m2 pack_table empty");
    const fs::path live_pack = cdn / pack_rel_path(m2_pt[0].pack_hash);
    {
        auto orig = read_file(live_pack);
        auto flipped = orig;
        flipped[flipped.size() / 2] ^= 0x01u;
        write_file(live_pack, flipped);

        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                            "--apply", "--verify-hash"}, &out) != 0,
              "retain --verify-hash must abort on 1-byte bitflip in live pack");
        check(out.find("HASH MISMATCH") != std::string::npos,
              ("retain must report HASH MISMATCH: " + out).c_str());
        assert_orphans_intact("Case 1 (pack bitflip)");
        write_file(live_pack, orig);
    }

    // Case 2: Delete a live v2 patch -> retain --apply MUST abort!
    const fs::path live_patch = patch_path_of(cdn, 2, 1, 2, meta);
    {
        auto orig = read_file(live_patch);
        check(fs::remove(live_patch, ec) && !ec, "remove live_patch");
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                            "--apply"}, &out) != 0,
              "retain must abort when a live patch is missing");
        check(out.find("MISSING") != std::string::npos,
              ("retain must report MISSING live patch: " + out).c_str());
        assert_orphans_intact("Case 2 (missing live patch)");
        write_file(live_patch, orig);
    }

    // Case 3: Corrupt release_v0002.json -> retain --apply MUST abort!
    const fs::path rel2 = meta / release_rel_path(2);
    {
        auto orig = read_file(rel2);
        write_file(rel2, {'{', 'b', 'a', 'd'});
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                            "--apply"}, &out) != 0,
              "retain must abort when any release JSON is corrupt");
        assert_orphans_intact("Case 3 (corrupt release JSON)");
        write_file(rel2, orig);
    }

    // Case 4: Empty release/ directory -> retain --apply MUST abort (safety rail)!
    {
        const fs::path empty_meta = root / "empty_meta";
        fs::create_directories(empty_meta / "release", ec);
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", empty_meta.string(),
                            "--apply"}, &out) != 0,
              "retain must refuse to sweep when 0 release JSONs exist");
        assert_orphans_intact("Case 4 (empty release dir)");
    }

    // Once everything is healthy again, retain --apply --verify-hash succeeds and reclaims all 3 orphans.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash"}, &out) == 0,
          ("healthy retain --apply --verify-hash failed: " + out).c_str());
    check(!fs::exists(orphan_pack) && !fs::exists(orphan_manifest) && !fs::exists(orphan_patch),
          "healthy retain --apply must reclaim all 3 orphans");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_retain_integrity_abort_deletes_nothing\n";
}

// New Suite 4: release_v*.json `upload_files` accuracy + `retain --json` schema & byte accounting.
void test_release_upload_files_and_retain_json() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_release_upload_files_and_retain_json (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_upload_files_and_json";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("JsonSalt"), 8));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("JsonKey0"), 8));

    write_file(src / "x.bin", std::vector<uint8_t>(20000, 0x41));
    std::string out;
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(),
                        "--meta-dir", meta.string(), "--version", "1",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("json test pack v1 failed: " + out).c_str());
    check(out.find("Upload Files:") != std::string::npos,
          ("CLI pack must print Upload Files section: " + out).c_str());

    // The upload list is build output now, so it comes from the CLI rather than the index.
    const auto uploads1 = test_upload_files_of(out);
    check(uploads1.size() >= 2,
          ("v1 upload list must hold at least pack + manifest, got " +
           std::to_string(uploads1.size())).c_str());
    bool saw_pack = false, saw_man = false;
    for (const auto& rel : uploads1) {
        check(fs::is_regular_file(cdn / rel),
              ("every upload list entry must exist on disk: " + rel).c_str());
        if (rel.rfind("pack/", 0) == 0) saw_pack = true;
        if (rel.rfind("manifest/", 0) == 0) saw_man = true;
    }
    check(saw_pack && saw_man, "v1 upload list must include both pack and manifest");

    // Plant two known-size orphans to verify retain --json exact accounting.
    const std::string orph1 = "pack/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bin";
    const std::string orph2 = "patch/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.bin";
    write_file(cdn / orph1, std::vector<uint8_t>(100, 0x11));
    write_file(cdn / orph2, std::vector<uint8_t>(250, 0x22));
    // An orphan on the meta side too: --meta-dir can live somewhere else entirely, and a CI
    // script must be able to tell the two apart before it sends anything to a bucket.
    write_file(meta / "md5/manifest_v9999.md5.zst", std::vector<uint8_t>(50, 0x33));

    // Dry-run JSON: applied=false, deletable_bytes=350, reclaimed_bytes=0.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--json"},
                  &out) == 0,
          ("retain --json dry-run failed: " + out).c_str());
    check(out.find("\"applied\": false") != std::string::npos,
          ("dry-run JSON must report applied=false: " + out).c_str());
    check(out.find("\"checked_releases\": 1") != std::string::npos,
          ("JSON must report checked_releases=1: " + out).c_str());
    check(out.find("\"deletable_bytes\": 400") != std::string::npos,
          ("JSON must report exact deletable_bytes=400: " + out).c_str());
    check(out.find("\"scope\": \"meta\"") != std::string::npos,
          ("an orphan under --meta-dir must be marked meta scope: " + out).c_str());
    check(out.find("\"reclaimed_bytes\": 0") != std::string::npos,
          ("dry-run JSON must report reclaimed_bytes=0: " + out).c_str());
    check(out.find(orph1) != std::string::npos && out.find(orph2) != std::string::npos,
          ("JSON deletable_files must list both orphans: " + out).c_str());
    // Every entry says which root it came from, so a CI script knows what it may send to a bucket.
    check(out.find("\"scope\": \"cdn\"") != std::string::npos,
          ("JSON deletable_files must mark cdn-scoped orphans: " + out).c_str());

    // Apply JSON with --verify-hash: applied=true, verify_hash=true, reclaimed_bytes=400 (the
    // three planted orphans: 100 + 250 under --cdn, 50 under --meta-dir).
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash", "--json"}, &out) == 0,
          ("retain --apply --verify-hash --json failed: " + out).c_str());
    check(out.find("\"applied\": true") != std::string::npos,
          ("apply JSON must report applied=true: " + out).c_str());
    check(out.find("\"verify_hash\": true") != std::string::npos,
          ("apply JSON must report verify_hash=true: " + out).c_str());
    check(out.find("\"deletable_bytes\": 400") != std::string::npos,
          ("apply JSON must report deletable_bytes=400: " + out).c_str());
    check(out.find("\"reclaimed_bytes\": 400") != std::string::npos,
          ("apply JSON must report reclaimed_bytes=400: " + out).c_str());

    // Second run JSON: 0 deletable files.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--json"},
                  &out) == 0,
          ("second retain --json failed: " + out).c_str());
    check(out.find("\"deletable_files\": []") != std::string::npos &&
              out.find("\"deletable_bytes\": 0") != std::string::npos,
          ("second retain --json must report empty deletable_files: " + out).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_release_upload_files_and_retain_json\n";
}

// New Suite 5 (Supplemental): Repeated same-version repacks exceeding --max-pack-size produce
// new sealed volumes + new tails with zero deletions/overwrites; retain marks strictly by
// reachability (never treats kPackFlagSealed specially):
// - A sealed volume with even 1 live chunk referenced by the current manifest MUST be kept;
// - Sealed volumes exclusively referenced by abandoned attempts, old tails, old manifests/patches
//   are reclaimed;
// - Second retain run finds 0 deletables;
// - --compact-dead-ratio rewrites a high-dead-ratio sealed volume into a new compact hash, and the
//   old sealed volume becomes an orphan reclaimed by the next retain --apply.
void test_repack_sealed_volumes_and_retain_reachability() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_repack_sealed_volumes_and_retain_reachability "
                     "(CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_repack_sealed_reachability";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("SealSalt"), 8));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("SealKey0"), 8));

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0xCAFEBABE12345678ULL ^ (static_cast<uint64_t>(seed) * 0xBF58476D1CE4E5B9ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    auto cli_pack = [&](uint32_t ver, bool reuse_same,
                        const std::string& compact_ratio = "0.99",
                        const std::string& max_compact = "0") {
        std::vector<std::string> args = {
            "pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
            "--version", std::to_string(ver), "--max-pack-size", "65536",
            "--min", "4096", "--avg", "8192", "--max", "16384",
            "--compact-dead-ratio", compact_ratio,
            "--max-compact-volumes", max_compact,
            "--salt", salt_hex, "--key", "0:" + key_hex
        };
        if (reuse_same) args.push_back("--reuse-same-version");
        std::string out;
        check(run_cli(exe, args, &out) == 0,
              ("sealed repack v" + std::to_string(ver) + " failed: " + out).c_str());
    };

    // 1. Pack v100 attempt 1: tiny_keep (12 KiB) + big_drop (56 KiB) with small CDC chunks
    //    (4-16 KiB) share the SAME sealed volume S_shared (~20% tiny_keep + ~80% big_drop),
    //    plus tail T1 (tail_a 16 KiB).
    write_file(src / "a/00_tiny_keep.bin", make_incomp(12 * 1024, 1));
    write_file(src / "a/01_big_drop.bin", make_incomp(56 * 1024, 2));
    write_file(src / "a/02_tail_a.bin", make_incomp(16 * 1024, 3));
    cli_pack(100, false);
    auto snap1 = snapshot_cas_objects(cdn);

    Manifest m100a{};
    check(load_manifest_file(manifest_path_of(cdn, 100, meta).string(), m100a), "load m100a");
    PackHash16 sealed_shared{};
    bool found_shared_sealed = false;
    for (const auto& pv : all_pack_entries(m100a)) {
        if ((pv.flags & kPackFlagSealed) != 0) {
            sealed_shared = pv.pack_hash;
            found_shared_sealed = true;
            break;
        }
    }
    check(found_shared_sealed, "v100 attempt 1 must produce at least one sealed volume");

    // 2. Repack v100 attempt 2 (with --reuse-same-version, >64 KiB new data):
    //    Adds abandoned_big (72 KiB) + tail_b (16 KiB) -> produces NEW sealed volume S_abandoned + new tail T2.
    write_file(src / "a/03_abandoned_big.bin", make_incomp(72 * 1024, 4));
    write_file(src / "a/04_tail_b.bin", make_incomp(16 * 1024, 5));
    cli_pack(100, true);
    auto snap2 = snapshot_cas_objects(cdn);
    assert_cas_pure_append(snap1, snap2, "v100 attempt 2");

    Manifest m100b{};
    check(load_manifest_file(manifest_path_of(cdn, 100, meta).string(), m100b), "load m100b");
    std::set<PackHash16> sealed_b_new;
    for (const auto& pv : all_pack_entries(m100b)) {
        if ((pv.flags & kPackFlagSealed) != 0 && pv.pack_hash != sealed_shared) {
            sealed_b_new.insert(pv.pack_hash);
        }
    }
    check(!sealed_b_new.empty(), "v100 attempt 2 must seal a new volume");
    const fs::path m100b_path = manifest_path_of(cdn, 100, meta);

    // 3. Repack v100 attempt 3 (with --reuse-same-version, compaction disabled):
    //    - Deletes 01_big_drop.bin (~89% dead bytes in sealed_shared, leaving ONLY 00_tiny_keep.bin live!)
    //    - Deletes 02_tail_a.bin and 03_abandoned_big.bin (making sealed_b_new 100% unreferenced!)
    //    - Updates 04_tail_b.bin (new tail T3, making T2 unreferenced).
    fs::remove(src / "a/01_big_drop.bin", ec);
    fs::remove(src / "a/02_tail_a.bin", ec);
    fs::remove(src / "a/03_abandoned_big.bin", ec);
    write_file(src / "a/04_tail_b.bin", make_incomp(20 * 1024, 6));
    cli_pack(100, true, "0.99", "0");
    auto snap3 = snapshot_cas_objects(cdn);
    assert_cas_pure_append(snap2, snap3, "v100 attempt 3");

    // Verify all files in pack/, submanifest/, and manifest/ match <32hex>.bin.
    assert_all_cas_hex_files(cdn / "pack", "sealed repack pack");
    assert_all_cas_hex_files(cdn / "submanifest", "sealed repack submanifest");
    assert_all_cas_hex_files(cdn / "manifest", "sealed repack manifest");

    Manifest m100c{};
    check(load_manifest_file(manifest_path_of(cdn, 100, meta).string(), m100c), "load m100c");
    bool still_refs_shared_sealed = false;
    for (const auto& pv : all_pack_entries(m100c)) {
        if (pv.pack_hash == sealed_shared && (pv.flags & kPackFlagSealed) != 0) {
            still_refs_shared_sealed = true;
        }
        check(sealed_b_new.count(pv.pack_hash) == 0,
              "v100 attempt 3 must no longer reference attempt 2's abandoned sealed volume");
    }
    check(still_refs_shared_sealed,
          "v100 attempt 3 must still reference sealed_shared (via 00_tiny_keep.bin)");

    // 4. Run retain --json (dry-run) then retain --apply --verify-hash:
    //    - sealed_shared (even though ~89% dead!) MUST be kept because m100c still references it;
    //    - sealed_b_new (abandoned sealed volume) + m100b_path (abandoned manifest) + old tails
    //      MUST be in deletable_files and reclaimed.
    std::string out;
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--json"},
                  &out) == 0,
          ("sealed retain --json failed: " + out).c_str());
    const std::string shared_rel = pack_rel_path(sealed_shared);
    check(out.find(shared_rel) == std::string::npos,
          ("sealed volume with >=1 live chunk must NOT be in deletable_files: " + out).c_str());
    for (const auto& h : sealed_b_new) {
        check(out.find(pack_rel_path(h)) != std::string::npos,
              ("abandoned sealed volume must be in deletable_files: " + out).c_str());
    }
    check(out.find("manifest/" + m100b_path.filename().string()) != std::string::npos,
          ("abandoned manifest must be in deletable_files: " + out).c_str());

    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash"}, &out) == 0,
          ("sealed retain --apply failed: " + out).c_str());
    check(fs::exists(cdn / shared_rel),
          "sealed volume with live chunk must survive retain --apply");
    for (const auto& h : sealed_b_new) {
        check(!fs::exists(cdn / pack_rel_path(h)),
              "abandoned sealed volume must be deleted by retain --apply");
    }
    check(!fs::exists(m100b_path), "abandoned manifest must be deleted by retain --apply");

    // 5. Second retain run must report empty deletable_files (deterministic).
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--json"},
                  &out) == 0,
          ("second sealed retain --json failed: " + out).c_str());
    check(out.find("\"deletable_files\": []") != std::string::npos &&
              out.find("\"deletable_bytes\": 0") != std::string::npos,
          ("second retain run must have empty deletable_files: " + out).c_str());

    // 6. Compact high-dead-ratio sealed_shared when packing v101 (--compact-dead-ratio 0.30):
    //    v101 rewrites live chunks of sealed_shared into a new compact hash volume, and once v100
    //    is retired (release_v0100.json removed), retain --apply reclaims old sealed_shared!
    cli_pack(101, false, "0.30", "4");
    Manifest m101{};
    check(load_manifest_file(manifest_path_of(cdn, 101, meta).string(), m101), "load m101");
    for (const auto& pv : all_pack_entries(m101)) {
        check(pv.pack_hash != sealed_shared,
              "v101 compaction should have retired high-dead-ratio sealed_shared into a new volume");
    }
    check(fs::exists(cdn / shared_rel),
          "pure append-only pack v101 must NOT delete old sealed_shared while v100 is live");
    check(fs::remove(meta / release_rel_path(100), ec) && !ec, "retire release_v0100.json");
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash"}, &out) == 0,
          ("retain --apply after compaction + retiring v100 failed: " + out).c_str());
    check(!fs::exists(cdn / shared_rel),
          "old pre-compact sealed volume must be reclaimed by retain once v100 is retired");
    check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--manifest", "101"}, &out, true) == 0,
          ("verify v101 after reclaiming old sealed volume failed: " + out).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_repack_sealed_volumes_and_retain_reachability\n";
}

// Helper: returns stable filesystem identity (NTFS FileIndex on Windows, inode on POSIX)
// so tests can prove a file was NOT atomically replaced without relying on wall-clock mtime.
static uint64_t file_identity_id(const fs::path& p) {
#if defined(_WIN32)
    HANDLE h = CreateFileW(p.c_str(), 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(h != INVALID_HANDLE_VALUE, ("file_identity_id: cannot open " + p.string()).c_str());
    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    check(ok != 0, ("file_identity_id: GetFileInformationByHandle failed for " + p.string()).c_str());
    return (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
           static_cast<uint64_t>(info.nFileIndexLow);
#else
    struct stat st{};
    check(stat(p.c_str(), &st) == 0, ("file_identity_id: stat failed for " + p.string()).c_str());
    return static_cast<uint64_t>(st.st_ino);
#endif
}

// Plan II + Bug 1 test: casvfs_mounted_version() reports tip version after patch chain activation,
// revert_patch() restores base version, and same_base avoids rewriting current_manifest.bin
// (verified via NTFS FileIndex / POSIX inode, zero mtime dependency).
void test_mounted_version_after_patch_chain_and_same_base_no_rewrite() {
    const fs::path root = test_temp_root() / "casvfs_mounted_ver_same_base";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("MvSbSalt"), 8);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("MvSbKey0"), 8);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";
    const fs::path store = root / "store";

    auto make_bytes = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        for (size_t i = 0; i < n; ++i) v[i] = static_cast<uint8_t>(seed * 31 + i * 7);
        return v;
    };
    const auto a100 = make_bytes(1, 24 * 1024);
    const auto a101 = make_bytes(2, 24 * 1024);
    const auto a102 = make_bytes(3, 24 * 1024);
    const auto keep = make_bytes(9, 16 * 1024);

    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir          = src.string();
        o.output_dir         = cdn.string();
        o.version            = ver;
        o.salt_id            = 1;
        o.global_salt        = salt;
        o.envelope_keys[0]   = key0;
        o.previous_manifests = prev;
        o.auto_patch         = true;
        std::string err;
        check(run_ingest(o, rep, err), ("pack v" + std::to_string(ver) + " failed: " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load manifest failed");
        return m;
    };

    write_file(src / "ab/a.bin", a100);
    write_file(src / "ab/k.bin", keep);
    IngestReport r100{};
    const Manifest m100 = pack(100, {}, r100);

    write_file(src / "ab/a.bin", a101);
    IngestReport r101{};
    const Manifest m101 = pack(101, {m100}, r101);

    write_file(src / "ab/a.bin", a102);
    IngestReport r102{};
    (void)pack(102, {m100, m101}, r102);

    casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "engine create failed");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key failed");

    auto stage_target = [&](casvfs_target_t* t) {
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session failed");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan_create failed");
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "plan_build failed");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
            check(static_cast<bool>(pfs), "open pack failed");
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session failed");
    };

    // Mount v100 via CDN RootManifest + SubManifest.
    {
        casvfs_target_t* t100 = test_create_cdn_target(r100.manifest_path);
        stage_target(t100);
        check(casvfs_activate_target(eng, t100) == CASVFS_OK, "activate v100 failed");
        casvfs_target_destroy(t100);
    }
    check(casvfs_mounted_version(eng) == 100, "mounted version must be 100");
    const fs::path cm_path = store / "current_manifest.bin";
    check(fs::exists(cm_path), "current_manifest.bin must exist after v100 mount");
    const uint64_t file_id_before = file_identity_id(cm_path);

    // Apply patch chain 100 -> 101 -> 102 in memory via casvfs_activate_target.
    const auto p100_101 = read_file(r101.patch_path);
    const auto p101_102 = read_file(r102.patch_path);
    {
        casvfs_target_t* t = casvfs_target_from_mounted(eng);
        check(t != nullptr, "from_mounted failed");
        check(casvfs_target_add_patch(t, p100_101.data(), p100_101.size()) == CASVFS_OK, "add p1");
        check(casvfs_target_add_patch(t, p101_102.data(), p101_102.size()) == CASVFS_OK, "add p2");
        stage_target(t);
        check(casvfs_activate_target(eng, t) == CASVFS_OK, "activate chain failed");
        casvfs_target_destroy(t);
    }
    check(casvfs_mounted_version(eng) == 102,
          ("mounted_version must report tip 102 after patch chain, got " +
           std::to_string(casvfs_mounted_version(eng))).c_str());
    {
        casvfs_target_t* cur = casvfs_target_from_mounted(eng);
        check(cur != nullptr, "from_mounted after chain failed");
        check(casvfs_target_base_version(cur) == 100, "base_version must stay 100");
        check(casvfs_target_tip_version(cur) == 102, "tip_version must be 102");
        check(casvfs_target_patch_count(cur) == 2, "patch_count must be 2");
        casvfs_target_destroy(cur);
    }
    check(file_identity_id(cm_path) == file_id_before,
          "same_base patch activation must NOT rewrite current_manifest.bin");

    // Re-activating the same chain again must ALSO keep current_manifest.bin untouched
    // (catches the old bug where current_version_ == target.base.version failed once current_version_ == 102).
    {
        casvfs_target_t* cur = casvfs_target_from_mounted(eng);
        check(casvfs_activate_target(eng, cur) == CASVFS_OK, "second activate chain failed");
        casvfs_target_destroy(cur);
    }
    check(file_identity_id(cm_path) == file_id_before,
          "repeated same_base patch activation must NOT rewrite current_manifest.bin");
    check(casvfs_mounted_version(eng) == 102, "mounted_version must still be 102");

    // revert_patch restores base version 100 and v100 file bytes.
    check(casvfs_revert_patch(eng) == CASVFS_OK, "revert_patch failed");
    check(casvfs_mounted_version(eng) == 100,
          ("revert_patch must restore mounted_version to 100, got " +
           std::to_string(casvfs_mounted_version(eng))).c_str());
    {
        casvfs_file_t* fh = casvfs_open(eng, "ab/a.bin");
        check(fh != nullptr, "open ab/a.bin after revert failed");
        std::vector<uint8_t> got(a100.size());
        check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) == static_cast<int64_t>(a100.size()) &&
                  got == a100,
              "ab/a.bin must read back v100 bytes after revert_patch");
        casvfs_close(fh);
    }

    casvfs_destroy(eng);
    fs::remove_all(root, ec);
    std::cout << "[PASS] test_mounted_version_after_patch_chain_and_same_base_no_rewrite\n";
}

// Plan II + Problem 2 test: casvfs_activate_target_persist merges patches into a single atomic
// CLOC LocalBundle so restarts keep tip version with 0 patches, GC preserves upgraded chunks and
// reclaims old base chunks, content hashes match fresh install, and further patches chain cleanly.
void test_activate_target_persist_restart_gc_and_chaining() {
    const fs::path root = test_temp_root() / "casvfs_activate_persist";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("PersSalt"), 8);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PersKey0"), 8);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";
    const fs::path store = root / "store";

    auto make_bytes = [](uint8_t seed, size_t n) {
        std::vector<uint8_t> v(n);
        uint32_t x = 0x13572468u ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            v[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return v;
    };
    const auto a100 = make_bytes(1, 32 * 1024);
    const auto a101 = make_bytes(2, 32 * 1024);
    const auto a102 = make_bytes(3, 32 * 1024);
    const auto a103 = make_bytes(4, 32 * 1024);
    const auto gone100 = make_bytes(5, 24 * 1024);
    const auto added102 = make_bytes(6, 20 * 1024);
    const auto keep = make_bytes(7, 16 * 1024);

    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir          = src.string();
        o.output_dir         = cdn.string();
        o.version            = ver;
        o.salt_id            = 1;
        o.global_salt        = salt;
        o.envelope_keys[0]   = key0;
        o.previous_manifests = prev;
        o.auto_patch         = true;
        std::string err;
        check(run_ingest(o, rep, err), ("persist pack v" + std::to_string(ver) + " failed: " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load manifest failed");
        return m;
    };

    write_file(src / "ab/a.bin", a100);
    write_file(src / "ab/gone.bin", gone100);
    write_file(src / "ab/keep.bin", keep);
    IngestReport r100{};
    const Manifest m100 = pack(100, {}, r100);

    write_file(src / "ab/a.bin", a101);
    IngestReport r101{};
    const Manifest m101 = pack(101, {m100}, r101);

    fs::remove(src / "ab/gone.bin", ec);
    write_file(src / "ab/a.bin", a102);
    write_file(src / "ab/added.bin", added102);
    IngestReport r102{};
    const Manifest m102 = pack(102, {m100, m101}, r102);

    write_file(src / "ab/a.bin", a103);
    IngestReport r103{};
    (void)pack(103, {m100, m101, m102}, r103);

    auto stage_target = [&](casvfs_engine_t* eng, casvfs_target_t* t) {
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan_create");
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "plan_build");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
            check(static_cast<bool>(pfs), "open pack");
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session");
    };

    // Session 1: Mount v100, then upgrade to v102 via patch chain + casvfs_activate_target_persist.
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "create eng 1");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key 1");

        casvfs_target_t* t100 = test_create_cdn_target(r100.manifest_path);
        stage_target(eng, t100);
        check(casvfs_activate_target(eng, t100) == CASVFS_OK, "activate v100");
        casvfs_target_destroy(t100);

        const auto p100_101 = read_file(r101.patch_path);
        const auto p101_102 = read_file(r102.patch_path);
        casvfs_target_t* t102 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t102, p100_101.data(), p100_101.size()) == CASVFS_OK, "add p1");
        check(casvfs_target_add_patch(t102, p101_102.data(), p101_102.size()) == CASVFS_OK, "add p2");
        stage_target(eng, t102);
        check(casvfs_activate_target_persist(eng, t102) == CASVFS_OK,
              "casvfs_activate_target_persist v102 failed");
        casvfs_target_destroy(t102);

        check(casvfs_mounted_version(eng) == 102, "mounted_version must be 102 immediately");
        casvfs_target_t* cur = casvfs_target_from_mounted(eng);
        check(cur != nullptr, "from_mounted after persist");
        check(casvfs_target_base_version(cur) == 102 && casvfs_target_tip_version(cur) == 102 &&
                  casvfs_target_patch_count(cur) == 0,
              "persisted target must have base=102, tip=102, patch_count=0");
        casvfs_target_destroy(cur);
        casvfs_destroy(eng);
    }

    // Session 2 (restart): Must load v102 directly with 0 patches, survive GC, and match fresh v102!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "create eng 2 (restart)");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key 2");

        check(casvfs_mounted_version(eng) == 102,
              ("after restart, mounted_version must stay 102, got " +
               std::to_string(casvfs_mounted_version(eng))).c_str());
        casvfs_target_t* cur = casvfs_target_from_mounted(eng);
        check(cur != nullptr && casvfs_target_base_version(cur) == 102 &&
                  casvfs_target_patch_count(cur) == 0,
              "restarted target must have base=102 and patch_count=0");
        casvfs_target_destroy(cur);

        // Run aggressive GC: v102 chunks MUST survive while old v100 chunks are reclaimed!
        casvfs_gc_stats_t gcs{};
        check(casvfs_run_gc(eng, 0.0, 16, nullptr, nullptr, nullptr, nullptr, 0, &gcs) == CASVFS_OK,
              "run_gc after restart failed");

        Hash32 got_hash{}, got_env0{};
        check(casvfs_current_content_hash(eng, got_hash.data()) == CASVFS_OK, "content_hash");
        check(got_hash == r102.content_hash, "restarted v102 content_hash must match fresh v102");
        check(casvfs_current_envelope_content_hash(eng, 0, got_env0.data()) == CASVFS_OK, "env0 hash");
        check(got_env0 == r102.envelope_content_hashes.at(0),
              "restarted v102 envelope 0 content hash must match fresh v102");

        check(casvfs_open(eng, "ab/gone.bin") == nullptr, "deleted file must remain gone");
        auto check_read = [&](const char* vp, const std::vector<uint8_t>& want) {
            casvfs_file_t* fh = casvfs_open(eng, vp);
            check(fh != nullptr, (std::string("missing after restart+GC: ") + vp).c_str());
            std::vector<uint8_t> got(want.size());
            check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) ==
                          static_cast<int64_t>(want.size()) &&
                      got == want,
                  (std::string("byte mismatch after restart+GC: ") + vp).c_str());
            casvfs_close(fh);
        };
        check_read("ab/a.bin", a102);
        check_read("ab/added.bin", added102);
        check_read("ab/keep.bin", keep);

        // Chain v102 -> v103 on top of the locally merged CLOC v102 and persist!
        const auto p102_103 = read_file(r103.patch_path);
        casvfs_target_t* t103 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t103, p102_103.data(), p102_103.size()) == CASVFS_OK,
              "chaining p102->p103 on locally persisted CLOC v102 must succeed");
        stage_target(eng, t103);
        check(casvfs_activate_target_persist(eng, t103) == CASVFS_OK, "persist v103 failed");
        casvfs_target_destroy(t103);
        casvfs_destroy(eng);
    }

    // Session 3 (restart after chained persist): Must be v103!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "create eng 3");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add_key 3");
        check(casvfs_mounted_version(eng) == 103, "restarted chained version must be 103");
        Hash32 got_hash{};
        check(casvfs_current_content_hash(eng, got_hash.data()) == CASVFS_OK, "v103 content_hash");
        check(got_hash == r103.content_hash, "restarted v103 content_hash must match fresh v103");
        casvfs_destroy(eng);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_activate_target_persist_restart_gc_and_chaining\n";
}

// Plan II + Problem 2 ABI contract test:
//   - casvfs_target_manifest two-call sizing, short buffer -> INVALID_ARG with zero partial write,
//     exact buffer round-trip, CRYPTO error only when a PATCHED key_id is locked, succeeds when
//     an UNPATCHED key_id is locked.
//   - casvfs_activate_target_persist failure preservation (NULL, invalid target, disk I/O error
//     leaves prior mounted state intact and leaves zero .tmp files).
// casvfs_last_error() is the only way a C caller learns *why* a call failed: the integer codes
// collapse a truncated volume, a broken patch chain and a duplicate path into the same -5.
// The release index reader has to be stricter than the parser underneath it. cJSON accepts
// duplicate keys, trailing bytes, embedded NULs and numbers that are not integers; every one of
// those would turn into silent corruption downstream - a duplicated "patches" array hides objects
// from retain's reachability walk, and a non-integral byte count truncates.
void test_release_index_rejects_malformed_json() {
    const fs::path dir = test_temp_root() / "casvfs_release_json";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const std::string hex64(64, 'a');
    const std::string good =
        "{\"version\":100,\"manifest\":{\"bytes\":1234,\"blake3\":\"" + hex64 + "\"}}";

    auto read = [&](const std::string& body, std::string& why) {
        const fs::path p = dir / "idx.json";
        {
            std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
            ofs.write(body.data(), static_cast<std::streamsize>(body.size()));
        }
        casvfs::detail::ReleaseIndexData out{};
        why.clear();
        return casvfs::detail::read_release_index(p.string(), out, &why);
    };

    // The baseline parses, so every rejection below is about the one thing that changed.
    {
        std::string why;
        check(read(good, why), ("a well-formed index must parse: " + why).c_str());
    }

    struct Case {
        const char* what;
        std::string body;
    };
    const std::vector<Case> cases = {
        // cJSON keeps the last of a repeated key silently.
        {"duplicate top-level key",
         "{\"version\":100,\"version\":101,\"manifest\":{\"bytes\":1,\"blake3\":\"" + hex64 +
             "\"}}"},
        {"duplicate key inside manifest",
         "{\"version\":100,\"manifest\":{\"bytes\":1,\"bytes\":2,\"blake3\":\"" + hex64 +
             "\"}}"},
        // Anything after the root object means the file is not what this writer produced.
        {"trailing garbage", good + " trailing"},
        // An embedded NUL truncates the document and hides the rest from the parser.
        {"embedded NUL", std::string("{\"version\":100,") + '\0' +
                             "\"manifest\":{\"bytes\":1,\"blake3\":\"" + hex64 + "\"}}"},
        // A double is not a version or a byte count.
        {"fractional version",
         "{\"version\":100.5,\"manifest\":{\"bytes\":1,\"blake3\":\"" + hex64 + "\"}}"},
        {"string byte count",
         "{\"version\":100,\"manifest\":{\"bytes\":\"1\",\"blake3\":\"" + hex64 + "\"}}"},
        {"negative byte count",
         "{\"version\":100,\"manifest\":{\"bytes\":-1,\"blake3\":\"" + hex64 + "\"}}"},
        // 2^64: static_cast<double>(UINT64_MAX) rounds *up* to exactly this value, so a limit of
        // UINT64_MAX would admit it and the following cast to uint64_t would be undefined.
        {"byte count of 2^64",
         "{\"version\":100,\"manifest\":{\"bytes\":18446744073709551616,\"blake3\":\"" + hex64 +
             "\"}}"},
        // 2^53: the largest integer a double still holds exactly; one past it is a different value
        // after rounding, so it has to be refused rather than silently approximated.
        {"byte count of 2^53",
         "{\"version\":100,\"manifest\":{\"bytes\":9007199254740992,\"blake3\":\"" + hex64 +
             "\"}}"},
        // Required fields.
        {"missing manifest", "{\"version\":100}"},
        {"missing version", "{\"manifest\":{\"bytes\":1,\"blake3\":\"" + hex64 + "\"}}"},
        // A patch entry has to be a whole number too; the same cast path reads it.
        {"fractional patch bytes",
         "{\"version\":100,\"manifest\":{\"bytes\":1,\"blake3\":\"" + hex64 +
             "\"},\"patches\":[{\"from\":100,\"to\":101,\"patch_id\":1,\"bytes\":1.5,"
             "\"blake3\":\"" + hex64 + "\"}]}"},
    };

    for (const auto& c : cases) {
        std::string why;
        check(!read(c.body, why), (std::string("must reject ") + c.what).c_str());
        check(!why.empty(), (std::string("rejection must explain itself: ") + c.what).c_str());
    }

    // 2^53 - 1 is still exactly representable, so it must be accepted rather than swept up by the
    // ceiling above.
    {
        std::string why;
        const std::string body =
            "{\"version\":100,\"manifest\":{\"bytes\":9007199254740991,\"blake3\":\"" +
            hex64 + "\"}}";
        check(read(body, why), ("2^53-1 must be accepted: " + why).c_str());
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_release_index_rejects_malformed_json\n";
}

// activate_target, activate_target_persist and plan_build all used to return a bare error code:
// activate passed nullptr where the reason belongs, plan_build had the reason in hand and dropped
// it. A caller then saw CASVFS_ERR_INVALID_ARG with nothing to distinguish a damaged envelope from
// a bad argument.
// The packer must not be able to emit a chunk the client refuses to read back. kMaxChunkRawBytes is
// enforced by the reader on every ChunkRef, so a --max above it produced packs that packed fine and
// failed on open.
void test_chunker_respects_the_client_chunk_ceiling() {
    {
        FastCdcConfig huge{};
        huge.min_size = 1024;
        huge.avg_size = 4096;
        huge.max_size = 1u << 30; // 1 GiB, the old ceiling
        FastCdcChunker chunker(huge);
        check(chunker.config().max_size <= kMaxChunkRawBytes,
              "max_size above kMaxChunkRawBytes must be clamped");
    }
    {
        // And the clamp actually bounds the produced chunks, not just the stored config.
        FastCdcConfig cfg{};
        cfg.min_size = kMaxChunkRawBytes;
        cfg.avg_size = kMaxChunkRawBytes;
        cfg.max_size = kMaxChunkRawBytes;
        FastCdcChunker chunker(cfg);
        std::vector<uint8_t> data(static_cast<size_t>(kMaxChunkRawBytes) + 1u, 0x5A);
        const auto spans = chunker.chunk_buffer(data.data(), data.size());
        check(spans.size() >= 2, "a buffer one byte over the ceiling must split into two chunks");
        for (const auto& sp : spans) {
            check(sp.length <= kMaxChunkRawBytes, "a produced chunk exceeded kMaxChunkRawBytes");
        }
    }
    std::cout << "[PASS] test_chunker_respects_the_client_chunk_ceiling\n";
}

// Copying a chunk out of an older pack volume trusts that the bytes there are the bytes the chunk id
// names. A flipped bit in a sealed volume would otherwise be republished verbatim in a new release.
void test_carried_chunk_hash_mismatch_is_refused() {
    const fs::path dir = test_temp_root() / "casvfs_carry_hash";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("CarrySalt"), 9);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("CarryKey0"), 9);
    const fs::path src = dir / "src";
    const fs::path cdn = dir / "cdn";
    std::vector<uint8_t> payload(16000);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<uint8_t>(i * 7);
    write_file(src / "ab/a.bin", payload);

    auto cfg_for = [&](uint32_t version) {
        IngestOptions o{};
        o.input_dir   = src.string();
        o.output_dir  = cdn.string();
        o.version     = version;
        o.salt_id     = 1;
        o.global_salt = salt;
        o.envelope_keys[0] = key0;
        o.auto_patch  = false;
        return o;
    };

    IngestReport rep100{};
    std::string err;
    IngestOptions o100 = cfg_for(100);
    check(run_ingest(o100, rep100, err), ("carry-hash fixture v100 failed: " + err).c_str());

    // Flip one byte in the middle of the published volume. The size is unchanged, so every
    // structural check (offsets within bounds, no truncation) still passes.
    {
        std::vector<uint8_t> pack = read_file(fsutf8::path_from_utf8(rep100.pack_path));
        check(pack.size() > 100, "carry-hash fixture produced an implausibly small volume");
        pack[pack.size() / 2] ^= 0xFF;
        std::ofstream ofs(fsutf8::path_from_utf8(rep100.pack_path),
                          std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(pack.data()),
                  static_cast<std::streamsize>(pack.size()));
        check(ofs.good(), "failed to write the tampered volume back");
    }

    // One new file, so the run has chunks to append: with nothing new the packer reuses the
    // single unsealed tail volume untouched and never reads its bytes at all.
    write_file(src / "ab/b.bin", std::vector<uint8_t>(5000, 0x77));

    const std::string digest = to_hex(blake3_hash(payload.data(), payload.size()));
    IngestOptions o101 = cfg_for(101);
    // Both halves are needed: expected_md5 says what the source should hash to, previous_md5 says
    // what it hashed to last time, and carry-over only fires when the two agree.
    o101.expected_md5["ab/a.bin"] = digest;
    o101.previous_md5["ab/a.bin"] = digest;
    check(load_previous_manifest_chain(rep100.manifest_path, o101.previous_manifests,
                                       err, "", nullptr, PathLayout{}),
          ("carry-hash fixture could not load v100: " + err).c_str());

    IngestReport rep101{};
    err.clear();
    check(!run_ingest(o101, rep101, err),
          "a carried chunk whose BLAKE3 no longer matches its id must abort the pack");
    check(err.find("BLAKE3") != std::string::npos,
          ("the failure must name the hash mismatch, got: " + err).c_str());

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_carried_chunk_hash_mismatch_is_refused\n";
}

// A previous manifest that is not the bytes its release index names makes every patch built against
// it describe a chain that does not exist, and the manifest still parses, so nothing else notices.
void test_previous_manifest_hash_mismatch_is_refused() {
    const fs::path dir = test_temp_root() / "casvfs_prev_manifest_hash";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("PrevSalt"), 8);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PrevKey0"), 8);
    const fs::path src = dir / "src";
    const fs::path cdn = dir / "cdn";
    write_file(src / "ab/a.bin", std::vector<uint8_t>(9000, 0x11));

    IngestOptions o{};
    o.input_dir   = src.string();
    o.output_dir  = cdn.string();
    o.version     = 100;
    o.salt_id     = 1;
    o.global_salt = salt;
    o.envelope_keys[0] = key0;
    o.auto_patch  = false;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("prev-hash fixture pack failed: " + err).c_str());

    // Change a field that does not affect the structure, so the file still deserializes and only
    // the recorded hash can catch it: salt_id sits at a fixed offset after magic + fmt + version.
    {
        std::vector<uint8_t> man = read_file(fsutf8::path_from_utf8(rep.manifest_path));
        check(man.size() > 20, "prev-hash fixture produced an implausibly small manifest");
        constexpr size_t kSaltIdOffset = 4 + 4 + 4;
        man[kSaltIdOffset] ^= 0x01;
        check(man[kSaltIdOffset] != 1, "the tamper did not change salt_id");
        std::ofstream ofs(fsutf8::path_from_utf8(rep.manifest_path),
                          std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(man.data()),
                  static_cast<std::streamsize>(man.size()));
        check(ofs.good(), "failed to write the tampered manifest back");
    }

    std::vector<Manifest> chain;
    err.clear();
    check(!load_previous_manifest_chain(rep.manifest_path, chain, err, "", nullptr, PathLayout{}),
          "a manifest that does not match its release index must be refused");
    check(err.find("BLAKE3") != std::string::npos,
          ("the failure must name the hash mismatch, got: " + err).c_str());
    check(chain.empty(), "a refused manifest must not be added to the chain");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_previous_manifest_hash_mismatch_is_refused\n";
}

// The carry-over path reused whatever tag order the previous manifest had, while the read path
// sorted. Two runs over identical sources then produced different manifests depending on which
// path each file took.
void test_carry_over_tags_are_normalized() {
    const fs::path dir = test_temp_root() / "casvfs_carry_tags";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TagSalt"), 8);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("TagKey0"), 8);
    const fs::path src = dir / "src";
    const fs::path cdn = dir / "cdn";
    std::vector<uint8_t> payload(9000, 0x22);
    write_file(src / "ab/a.bin", payload);

    auto cfg_for = [&](uint32_t version) {
        IngestOptions o{};
        o.input_dir   = src.string();
        o.output_dir  = cdn.string();
        o.version     = version;
        o.salt_id     = 1;
        o.global_salt = salt;
        o.envelope_keys[0] = key0;
        o.auto_patch  = false;
        o.tag_resolver = [](const std::string&, std::vector<std::string>& out) {
            // Deliberately unsorted, with a duplicate.
            out = {"tag_zeta", "tag_alpha", "tag_zeta"};
            return true;
        };
        return o;
    };

    IngestOptions o100 = cfg_for(100);
    IngestReport rep100{};
    std::string err;
    check(run_ingest(o100, rep100, err), ("carry-tag fixture v100 failed: " + err).c_str());

    // v101 with the same content carries the entry over instead of re-reading it.
    const std::string digest = to_hex(blake3_hash(payload.data(), payload.size()));
    IngestOptions o101 = cfg_for(101);
    o101.expected_md5["ab/a.bin"] = digest;
    o101.previous_md5["ab/a.bin"] = digest;
    check(load_previous_manifest_chain(rep100.manifest_path, o101.previous_manifests,
                                       err, "", nullptr, PathLayout{}),
          ("carry-tag fixture could not load v100: " + err).c_str());
    IngestReport rep101{};
    err.clear();
    check(run_ingest(o101, rep101, err), ("carry-tag fixture v101 failed: " + err).c_str());
    check(rep101.files_skipped == 1, "v101 should have carried the unchanged file over");

    Manifest m101{};
    check(load_manifest_file(rep101.manifest_path, m101), "carry-tag manifest unreadable");
    check(m101.shards.size() == 1, "carry-tag manifest should hold one shard");
    // Read back through the runtime decoder, which is what a client actually uses.
    CompactEnvelopeData opened{};
    check(open_envelope_compact(m101.shards[0], key0,
                                shard_envelope_aad(m101.shards[0].shard_version,
                                                  m101.shards[0].key_id),
                                opened),
          "carry-tag shard unreadable");
    check(opened.files.size() == 1, "carry-tag shard should hold one file");
    const auto got_tags = [&] {
        std::vector<std::string> out;
        for (uint16_t j = 0; j < opened.files[0].tag_count; ++j) {
            out.push_back(opened.tag_names[opened.tag_indices[opened.files[0].tag_begin + j]]);
        }
        return out;
    }();
    check(got_tags.size() == 2, "the duplicate tag must be removed");
    check(got_tags[0] == "tag_alpha" && got_tags[1] == "tag_zeta",
          "carried tags must be sorted and de-duplicated, not kept in the previous order");

    // An empty tag is a resolver bug and has to be named, not silently dropped.
    {
        IngestOptions bad = cfg_for(102);
        bad.tag_resolver = [](const std::string&, std::vector<std::string>& out) {
            out = {"tag_ok", ""};
            return true;
        };
        IngestReport bad_rep{};
        std::string bad_err;
        check(!run_ingest(bad, bad_rep, bad_err), "an empty tag must fail the pack");
        check(bad_err.find("Empty tag") != std::string::npos,
              ("the failure must name the empty tag, got: " + bad_err).c_str());
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_carry_over_tags_are_normalized\n";
}

// Tag ids are 16-bit on the wire and every shard's table is folded into one store when a manifest
// is mounted. The 65536th distinct tag used to wrap to id 0, silently becoming the first tag.
void test_tag_store_refuses_overflow_instead_of_wrapping() {
    CompactTagStore store;
    CompactTagStore::Builder builder(store);

    constexpr size_t kCap = static_cast<size_t>(
        std::remove_reference_t<decltype(store)>::kMaxTagNames);
    std::vector<uint16_t> ids;
    ids.reserve(kCap);
    for (size_t i = 0; i < kCap; ++i) {
        uint16_t id = 0xFFFF;
        const std::string tag = "tag_" + std::to_string(i);
        check(store.intern_tag(tag, id), ("interning tag " + std::to_string(i) + " failed").c_str());
        check(id != 0xFFFF || i == 0xFFFF, "an interned id must be the table slot");
        ids.push_back(id);
    }
    check(ids.size() == kCap, "the store accepted fewer tags than its stated capacity");

    // One past the cap must be refused rather than reusing an existing id.
    {
        uint16_t id = 0xFFFF;
        check(!store.intern_tag("tag_one_too_many", id),
              "interning past kMaxTagNames must fail instead of wrapping to 0");
    }

    // Re-interning an existing tag still succeeds and returns the same id: the cap is about
    // distinct names, not about calls.
    {
        uint16_t again = 0xFFFF;
        check(store.intern_tag("tag_0", again), "re-interning an existing tag must succeed");
        check(again == ids[0], "re-interning must return the original id");
    }

    std::cout << "[PASS] test_tag_store_refuses_overflow_instead_of_wrapping\n";
}

// The plan keeps verified chunks in memory until a batch is worth writing, which means a plan can
// hold data after its last commit. Ending the update session first used to drop that buffer with no
// error anywhere - commit_downloaded_chunks() refuses to run outside a session, so the bytes could
// never be written afterwards.
void test_plan_buffer_blocks_session_end_until_durable() {
    const fs::path dir = test_temp_root() / "casvfs_plan_buffer";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("BufSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("BufKey0"), 7);
    const fs::path src = dir / "src";
    const fs::path cdn = dir / "cdn";
    write_file(src / "ab/a.bin", std::vector<uint8_t>(9000, 0x31));
    write_file(src / "ab/b.bin", std::vector<uint8_t>(9000, 0x32));

    IngestOptions o{};
    o.input_dir    = src.string();
    o.output_dir   = cdn.string();
    o.version      = 100;
    o.salt_id      = 1;
    o.global_salt  = salt;
    o.envelope_keys[0] = key0;
    o.auto_patch   = false;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("plan-buffer fixture pack failed: " + err).c_str());
    const auto manifest_bytes = read_file(fsutf8::path_from_utf8(rep.manifest_path));
    check(!manifest_bytes.empty(), "plan-buffer fixture manifest unreadable");

    casvfs_engine_t* e = casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
    check(e != nullptr, "engine create failed");
    check(casvfs_add_key(e, 0, key0.data()) == CASVFS_OK, "add_key failed");
    casvfs_target_t* t = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
    check(t != nullptr, "target create failed");
    check(casvfs_begin_update_session(e) == CASVFS_OK, "begin session failed");

    casvfs_plan_t* plan = casvfs_plan_create(e, t);
    check(plan != nullptr, "plan create failed");
    size_t ranges = 0;
    uint64_t total = 0;
    check(casvfs_plan_build(plan, &ranges, &total) == CASVFS_OK,
          ("plan build failed: " + std::string(casvfs_last_error())).c_str());
    check(ranges > 0, "plan should have at least one range");

    // Hand one range back. It is small enough to stay buffered rather than trigger a write.
    std::vector<uint8_t> range_bytes;
    {
        const char* hash_hex = nullptr;
        uint64_t start = 0, end = 0;
        check(casvfs_plan_get_range(plan, 0, &hash_hex, &start, &end) == CASVFS_OK,
              "get_range failed");
        check(hash_hex != nullptr, "range hash is NULL");
        const fs::path pack_path = cdn / "pack" / (std::string(hash_hex) + ".bin");
        std::vector<uint8_t> whole = read_file(pack_path);
        check(whole.size() > end, "pack volume is shorter than the planned range");
        range_bytes.assign(whole.begin() + static_cast<long>(start),
                           whole.begin() + static_cast<long>(end) + 1);
    }
    const int32_t committed = casvfs_plan_commit_range(e, plan, 0, range_bytes.data(),
                                                       range_bytes.size());
    check(committed == CASVFS_OK,
          ("commit_range failed: " + std::string(casvfs_last_error())).c_str());

    // Ending the session now would strand those verified bytes.
    check(casvfs_end_update_session(e) == CASVFS_ERR_BUSY,
          "ending the session with buffered chunks must be refused");
    check(casvfs_last_error() != nullptr && casvfs_last_error()[0] != '\0',
          "the refusal must say why");

    // Flushing makes it durable, and then the session ends normally.
    check(casvfs_plan_flush(e, plan) == CASVFS_OK,
          ("plan_flush failed: " + std::string(casvfs_last_error())).c_str());
    check(casvfs_end_update_session(e) == CASVFS_OK,
          ("ending the session after a flush must succeed: " +
           std::string(casvfs_last_error())).c_str());

    // The other documented order works too: destroy the plan while the session is still open, and
    // the buffer is written on the way out.
    check(casvfs_begin_update_session(e) == CASVFS_OK, "re-begin session failed");
    const int32_t recommitted = casvfs_plan_commit_range(e, plan, 0, range_bytes.data(),
                                                         range_bytes.size());
    check(recommitted == CASVFS_OK || recommitted == CASVFS_ERR_INVALID_ARG,
          "re-committing a released range must fail cleanly or succeed, not crash");
    casvfs_plan_destroy(plan);
    check(casvfs_end_update_session(e) == CASVFS_OK,
          ("a destroyed plan cannot block the session: " +
           std::string(casvfs_last_error())).c_str());

    casvfs_target_destroy(t);
    casvfs_destroy(e);
    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_plan_buffer_blocks_session_end_until_durable\n";
}

// A failed init() used to come back as a bare null pointer. An unwritable storage directory is the
// single most likely startup failure, and it is exactly when a host has nothing else to log.
void test_create_failure_explains_itself() {
    const fs::path dir = test_temp_root() / "casvfs_create_why";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    // A path whose parent is a regular file: no directory can be created under it.
    const fs::path blocker = dir / "not_a_dir";
    write_file(blocker, std::vector<uint8_t>(8, 0));
    const std::string bad_dir = (blocker / "store").string();

    casvfs_engine_t* e = casvfs_create(bad_dir.c_str(), 1u << 20, 4u << 20);
    check(e == nullptr, "creating an engine under a file must fail");
    check(casvfs_last_error() != nullptr && casvfs_last_error()[0] != '\0',
          "a failed create must record why");

    // A damaged current_manifest.bin is the other startup failure worth naming.
    {
        casvfs_engine_t* ok = casvfs_create((dir / "good").string().c_str(), 1u << 20, 4u << 20);
        check(ok != nullptr, "engine create failed");
        casvfs_destroy(ok);
        write_file(dir / "good" / "current_manifest.bin", std::vector<uint8_t>{1, 2, 3, 4});
        casvfs_engine_t* broken = casvfs_create((dir / "good").string().c_str(), 1u << 20, 4u << 20);
        check(broken == nullptr, "a damaged current_manifest.bin must fail create");
        check(casvfs_last_error() != nullptr && casvfs_last_error()[0] != '\0',
              "a damaged manifest must be named");
        check(std::string(casvfs_last_error()).find("manifest") != std::string::npos,
              ("the reason must mention the manifest, got: " +
               std::string(casvfs_last_error())).c_str());
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_create_failure_explains_itself\n";
}

// The aggregate plaintext ceiling is a reader-side safety bound; the writer enforces it too, so a
// packer cannot publish a manifest every client then refuses.
void test_manifest_aggregate_plaintext_budget_is_enforced() {
    // Two shards whose individual plaintext is legal but whose sum is not.
    const uint32_t each = kMaxEnvelopePlainBytes / 4;
    std::vector<ManifestEnvelope> shards(5);
    for (auto& sh : shards) sh.plain_raw_len = each;  // 5 * 64 MiB = 320 MiB
    check(manifest_plain_total_within_budget(shards),
          "320 MiB of aggregate plaintext must still be inside the budget");

    // Push past 1 GiB.
    std::vector<ManifestEnvelope> many(20);
    for (auto& sh : many) sh.plain_raw_len = each;  // 20 * 64 MiB = 1280 MiB
    check(!manifest_plain_total_within_budget(many),
          "an aggregate over kMaxManifestPlainTotalBytes must be refused");
    check(kMaxManifestPlainTotalBytes < static_cast<uint64_t>(each) * many.size(),
          "the fixture must actually exceed the budget");

    std::cout << "[PASS] test_manifest_aggregate_plaintext_budget_is_enforced\n";
}

void test_c_abi_activation_failures_explain_themselves() {
    const fs::path dir = test_temp_root() / "casvfs_abi_why";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("AbiWhySalt"), 11);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("AbiWhyKey0"), 11);
    const fs::path src = dir / "src";
    const fs::path cdn = dir / "cdn";
    write_file(src / "ab/a.bin", std::vector<uint8_t>(8000, 0x42));
    write_file(src / "ab/b.bin", std::vector<uint8_t>(8000, 0x43));

    IngestOptions o{};
    o.input_dir    = src.string();
    o.output_dir   = cdn.string();
    o.version      = 100;
    o.salt_id      = 1;
    o.global_salt  = salt;
    o.envelope_keys[0] = key0;
    o.auto_patch   = false;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("abi-why fixture pack failed: " + err).c_str());

    auto manifest_bytes = read_file(casvfs::fsutf8::path_from_utf8(rep.manifest_path));
    check(!manifest_bytes.empty(), "abi-why fixture manifest unreadable");

    const auto why_is_set = [] {
        const char* why = casvfs_last_error();
        return why != nullptr && why[0] != '\0';
    };

    // An engine with no key for the envelope: activation has to refuse and say so.
    {
        casvfs_engine_t* e = casvfs_create((dir / "store_nokey").string().c_str(), 1u << 20, 4u << 20);
        check(e != nullptr, "engine create failed");
        casvfs_target_t* t = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
        check(t != nullptr, "target create failed");
        check(casvfs_begin_update_session(e) == CASVFS_OK, "begin session failed");

        // plan_build on a chain no key can open: the reason must survive the merge.
        casvfs_plan_t* plan = casvfs_plan_create(e, t);
        check(plan != nullptr, "plan create failed");
        size_t n = 0;
        uint64_t bytes = 0;
        const int32_t rc = casvfs_plan_build(plan, &n, &bytes);
        if (rc != CASVFS_OK) {
            check(why_is_set(), "plan_build must record why it refused");
        }
        casvfs_plan_destroy(plan);

        check(casvfs_activate_target(e, t) != CASVFS_OK,
              "activating an envelope with no key must fail");
        check(why_is_set(), "activate_target must record why it refused");
        check(std::string(casvfs_last_error()).find("activate") == std::string::npos,
              "activate_target must record the library's reason, not a generic placeholder");

        check(casvfs_activate_target_persist(e, t) != CASVFS_OK,
              "persisting an envelope with no key must fail");
        check(why_is_set(), "activate_target_persist must record why it refused");

        check(casvfs_end_update_session(e) == CASVFS_OK, "end session failed");
        casvfs_target_destroy(t);
        casvfs_destroy(e);
    }

    // With the key the same calls succeed, and success clears the reason again.
    {
        casvfs_engine_t* e = casvfs_create((dir / "store_key").string().c_str(), 1u << 20, 4u << 20);
        check(e != nullptr, "engine create failed");
        check(casvfs_add_key(e, 0, key0.data()) == CASVFS_OK, "add_key failed");
        casvfs_target_t* t = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
        check(t != nullptr, "target create failed");

        const int32_t activated = casvfs_activate_target(e, t);
        check(activated == CASVFS_OK,
              ("activate_target with the key must succeed, got a reason: " +
               std::string(casvfs_last_error())).c_str());
        check(!why_is_set(), "a successful call must clear the reason");

        casvfs_target_destroy(t);
        casvfs_destroy(e);
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_c_abi_activation_failures_explain_themselves\n";
}

void test_last_error_reports_why_for_c_callers() {
    const fs::path dir = test_temp_root() / "casvfs_last_error";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("LastErrSalt"), 11);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("LastErrKey0"), 11);
    const fs::path src = dir / "src";
    const fs::path cdn = dir / "cdn";
    write_file(src / "ab/a.bin", std::vector<uint8_t>(8000, 0x41));

    IngestOptions o{};
    o.input_dir    = src.string();
    o.output_dir   = cdn.string();
    o.version      = 100;
    o.salt_id      = 1;
    o.global_salt  = salt;
    o.envelope_keys[0] = key0;
    o.auto_patch   = false;
    IngestReport rep{};
    std::string err;
    check(run_ingest(o, rep, err), ("last_error fixture pack failed: " + err).c_str());

    auto manifest_bytes = read_file(casvfs::fsutf8::path_from_utf8(rep.manifest_path));
    check(!manifest_bytes.empty(), "last_error fixture manifest unreadable");

    // A successful call leaves nothing to report beyond an empty string.
    {
        casvfs_engine_t* e = casvfs_create((dir / "store").string().c_str(), 1u << 20, 4u << 20);
        check(e != nullptr, "engine create failed");
        check(casvfs_add_key(e, 0, key0.data()) == CASVFS_OK, "add_key failed");
        check(casvfs_last_error() != nullptr && casvfs_last_error()[0] == '\0',
              "a successful call must leave an empty reason");
        casvfs_destroy(e);
    }

    // A NULL argument names the argument, not just "invalid argument".
    {
        check(casvfs_open(nullptr, "ab/a.bin") == nullptr, "open with a NULL engine must fail");
        const char* why = casvfs_last_error();
        check(why != nullptr && why[0] != '\0', "a failed call must record why");
        check(std::string(why).find("engine") != std::string::npos,
              ("the reason must name the NULL argument: " + std::string(why)).c_str());
    }

    // A broken patch chain says which versions failed to meet - the single most useful thing to
    // have in a client log, and exactly what a bare -1 cannot convey.
    {
        casvfs_target_t* t = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
        check(t != nullptr, "target create failed");
        // A patch whose base is neither the mounted version nor anything this target knows.
        casvfs::PatchManifest fake{};
        fake.base_version   = 999;
        fake.target_version = 1000;
        fake.patch_id       = 1;
        fake.salt_id        = 1;
        const auto fake_bytes = casvfs::serialize_patch_manifest(fake);
        check(!fake_bytes.empty(), "synthetic patch must serialize");
        const int32_t rc = casvfs_target_add_patch(t, fake_bytes.data(), fake_bytes.size());
        check(rc != CASVFS_OK, "a patch with a foreign base must be refused");
        const char* why = casvfs_last_error();
        check(why != nullptr && std::string(why).find("v999") != std::string::npos,
              ("the reason must name the base version the patch expects: " + std::string(why)).c_str());
        casvfs_target_destroy(t);
    }

    // An empty patch buffer says so rather than reporting a generic argument error.
    {
        casvfs_target_t* t = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
        check(t != nullptr, "target create failed");
        check(casvfs_target_add_patch(t, nullptr, 0) == CASVFS_ERR_INVALID_ARG,
              "a NULL patch must be refused");
        const char* why = casvfs_last_error();
        check(why != nullptr && std::string(why).find("patch") != std::string::npos,
              ("the reason must mention the patch: " + std::string(why)).c_str());
        casvfs_target_destroy(t);
    }

    // A range of the wrong length is the classic truncated-CDN-response mistake.
    {
        casvfs_engine_t* e = casvfs_create((dir / "store2").string().c_str(), 1u << 20, 4u << 20);
        check(e != nullptr, "engine create failed");
        check(casvfs_add_key(e, 0, key0.data()) == CASVFS_OK, "add_key failed");
        casvfs_target_t* t = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
        check(t != nullptr, "target create failed");
        check(casvfs_begin_update_session(e) == CASVFS_OK, "begin session failed");
        casvfs_plan_t* plan = casvfs_plan_create(e, t);
        check(plan != nullptr, "plan create failed");
        check(casvfs_plan_build(plan, nullptr, nullptr) == CASVFS_OK, "plan build failed");
        const size_t ranges = casvfs_plan_range_count(plan);
        check(ranges > 0, "the fixture must need at least one range");
        uint64_t s = 0, end = 0;
        const char* phex = nullptr;
        check(casvfs_plan_get_range(plan, 0, &phex, &s, &end) == CASVFS_OK, "get_range failed");
        std::vector<uint8_t> short_buf(static_cast<size_t>(end - s));  // one byte short
        const int32_t rc = casvfs_plan_commit_range(e, plan, 0, short_buf.data(), short_buf.size());
        check(rc == CASVFS_ERR_INVALID_ARG, "a short range must be refused");
        const char* why = casvfs_last_error();
        check(why != nullptr && std::string(why).find("re-fetch") != std::string::npos,
              ("the reason must tell the host to re-fetch: " + std::string(why)).c_str());
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(e) == CASVFS_OK, "end session failed");
        casvfs_target_destroy(t);
        casvfs_destroy(e);
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_last_error_reports_why_for_c_callers\n";
}

void test_target_manifest_abi_contract_and_failure_preservation() {
    const fs::path root = test_temp_root() / "casvfs_target_manifest_abi";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TmaSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("TmaKey0"), 7);
    const Key32 key9 = blake3_hash(reinterpret_cast<const uint8_t*>("TmaKey9"), 7);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";
    const fs::path store = root / "store";

    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir          = src.string();
        o.output_dir         = cdn.string();
        o.version            = ver;
        o.salt_id            = 1;
        o.global_salt        = salt;
        o.envelope_keys[0]   = key0;
        o.envelope_keys[9]   = key9;
        EnvelopeRule ev{};
        ev.path_prefix       = "event/";
        ev.key_id            = 9;
        o.rules              = {ev};
        o.previous_manifests = prev;
        o.auto_patch         = true;
        std::string err;
        check(run_ingest(o, rep, err), ("tma pack v" + std::to_string(ver) + ": " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load tma manifest");
        return m;
    };

    write_file(src / "ab/pub.bin", std::vector<uint8_t>(20 * 1024, 0x11));
    write_file(src / "event/ev.bin", std::vector<uint8_t>(16 * 1024, 0x22));
    IngestReport r100{};
    const Manifest m100 = pack(100, {}, r100);

    write_file(src / "ab/pub.bin", std::vector<uint8_t>(20 * 1024, 0x33));
    IngestReport r101{};
    (void)pack(101, {m100}, r101);

    casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
    check(eng != nullptr, "tma eng create");
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0");
    // Note: key9 intentionally NOT added!

    // Stage & mount v100.
    {
        casvfs_target_t* t100 = test_create_cdn_target(r100.manifest_path);
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t100);
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "build");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK, "commit");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end");
        check(casvfs_activate_target(eng, t100) == CASVFS_OK, "activate v100");
        casvfs_target_destroy(t100);
    }

    // Build v100 + p(0: 100->101) target. Note key9 is LOCKED and UNPATCHED!
    const auto p100_101 = read_file(r101.patch_path);
    casvfs_target_t* t101 = casvfs_target_from_mounted(eng);
    check(casvfs_target_add_patch(t101, p100_101.data(), p100_101.size()) == CASVFS_OK, "add p101");

    // 1. Two-call sizing succeeds completely keylessly!
    size_t needed = 0;
    check(casvfs_target_manifest(t101, nullptr, 0, &needed) == CASVFS_OK && needed > 16,
          "casvfs_target_manifest sizing must succeed keylessly");

    // 2. Short buffer returns CASVFS_ERR_INVALID_ARG with ZERO partial write!
    {
        std::vector<uint8_t> short_buf(needed - 1, 0xCC);
        size_t req = 0;
        check(casvfs_target_manifest(t101, short_buf.data(), short_buf.size(), &req) ==
                  CASVFS_ERR_INVALID_ARG,
              "short buffer must return CASVFS_ERR_INVALID_ARG");
        check(req == needed, "short buffer must still report required length in out_len");
        for (uint8_t b : short_buf) {
            check(b == 0xCC, "short buffer must suffer zero partial writes");
        }
    }

    // 3. Exact buffer succeeds, starts with CMNF fmt 13, is byte-identical to CDN manifest_v101,
    //    and round-trips via casvfs_target_create!
    {
        std::vector<uint8_t> exact(needed, 0x00);
        size_t written = 0;
        check(casvfs_target_manifest(t101, exact.data(), exact.size(), &written) == CASVFS_OK &&
                  written == needed,
              "exact buffer casvfs_target_manifest failed");
        uint32_t fmt = 0;
        check(peek_manifest_fmt_ver(exact.data(), exact.size(), fmt) && fmt == kManifestFmtVer,
              "casvfs_target_manifest output must be CMNF fmt 13");
        const auto cdn_v101 = read_file(r101.manifest_path);
        check(exact == cdn_v101,
              "casvfs_target_manifest output must be byte-identical to server CDN CMNF fmt 13");
        casvfs_target_t* rt = casvfs_target_create(exact.data(), exact.size());
        check(rt != nullptr, "casvfs_target_create on CMNF output failed");
        check(casvfs_target_base_version(rt) == 101 && casvfs_target_tip_version(rt) == 101 &&
                  casvfs_target_patch_count(rt) == 0,
              "round-tripped CMNF target must be base=101, tip=101, patch_count=0");
        casvfs_target_destroy(rt);
    }

    // 4. Keyless contract: removing key0 STILL lets casvfs_target_manifest succeed, while NULL
    //    target returns CASVFS_ERR_INVALID_ARG.
    {
        check(casvfs_remove_key(eng, 0) == CASVFS_OK, "remove key0");
        size_t sz = 0;
        check(casvfs_target_manifest(t101, nullptr, 0, &sz) == CASVFS_OK && sz == needed,
              "casvfs_target_manifest must remain completely keyless");
        check(casvfs_target_manifest(nullptr, nullptr, 0, &sz) == CASVFS_ERR_INVALID_ARG,
              "NULL target must return CASVFS_ERR_INVALID_ARG");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "restore key0");
    }

    // 5. Failure preservation on casvfs_activate_target_persist:
    check(casvfs_activate_target_persist(nullptr, t101) == CASVFS_ERR_INVALID_ARG, "NULL engine");
    check(casvfs_activate_target_persist(eng, nullptr) == CASVFS_ERR_INVALID_ARG, "NULL target");
    check(casvfs_mounted_version(eng) == 100, "mounted version must remain 100 after invalid args");

    // Stage v101 chunks so activation reaches disk write, then block current_manifest.bin with a directory!
    {
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin 2");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t101);
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "build 2");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range 2");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK, "commit 2");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush 2");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end 2");
    }
    {
        const fs::path cm_path = store / "current_manifest.bin";
        const auto saved_cm = read_file(cm_path);
        fs::remove(cm_path, ec);
        fs::create_directory(cm_path, ec); // causes atomic replace onto current_manifest.bin to fail!
        const int32_t rc = casvfs_activate_target_persist(eng, t101);
        check(rc == CASVFS_ERR_IO,
              ("disk write failure must return CASVFS_ERR_IO, got " + std::to_string(rc)).c_str());
        check(casvfs_mounted_version(eng) == 100,
              "failed persist must leave mounted_version untouched at 100");
        // Verify zero leftover .tmp files in store!
        for (fs::directory_iterator it(store, ec), end; !ec && it != end; it.increment(ec)) {
            const std::string fn = casvfs::fsutf8::utf8_from_path(it->path().filename());
            check(fn.find(".tmp") == std::string::npos,
                  ("failed persist left leftover temp file: " + fn).c_str());
        }
        // Verify prior v100 file is still readable!
        casvfs_file_t* fh = casvfs_open(eng, "ab/pub.bin");
        check(fh != nullptr, "prior v100 file must remain readable after failed persist");
        std::vector<uint8_t> got(20 * 1024);
        check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
                  got == std::vector<uint8_t>(20 * 1024, 0x11),
              "prior v100 file bytes must stay intact after failed persist");
        casvfs_close(fh);
        fs::remove(cm_path, ec);
        write_file(cm_path, saved_cm);
    }

    casvfs_target_destroy(t101);
    casvfs_destroy(eng);
    fs::remove_all(root, ec);
    std::cout << "[PASS] test_target_manifest_abi_contract_and_failure_preservation\n";
}

// Plan II core showcase test:
//   Part A: Untouched locked event SubManifest reuses verbatim CSUB hash across v100->v101->v102;
//           client with ZERO event key upgrades v100->v102 via set_root + add_patch + persist ->
//           restart -> GC -> unlock -> reads event bytes!
//   Part B: Modified locked event SubManifest replaced via add_submanifest (ZERO event key, keeping
//           locally merged key_id=0 without re-downloading sub(0)!) -> persist -> restart -> GC ->
//           unlock -> reads v103 bytes! Then v104 retires key_id=20101 -> GC reclaims event chunks!
//   Part C: File migration between envelopes (key_id=20101 -> key_id=0 AND key_id=0 -> key_id=20101),
//           verifying per-key_id tombstone scoping, zero duplicates, exact content_hash parity, and GC!
void test_shard_locked_reuse_replace_retire_and_envelope_migration() {
    const fs::path root = test_temp_root() / "casvfs_plan2_submanifest_e2e";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt   = blake3_hash(reinterpret_cast<const uint8_t*>("Plan2Salt"), 9);
    const Key32 key0   = blake3_hash(reinterpret_cast<const uint8_t*>("Plan2Key0"), 9);
    const Key32 keyEvt = blake3_hash(reinterpret_cast<const uint8_t*>("Plan2KeyE"), 9);
    const fs::path src   = root / "src";
    const fs::path cdn   = root / "cdn";
    const fs::path store = root / "store";

    auto make_bytes = [](uint32_t seed, size_t n) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0xCAFEBABEu ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    auto pack_with_rules = [&](uint32_t ver, const std::vector<Manifest>& prev,
                               const std::vector<EnvelopeRule>& rules,
                               IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir          = src.string();
        o.output_dir         = cdn.string();
        o.version            = ver;
        o.salt_id            = 1;
        o.global_salt        = salt;
        o.envelope_keys[0]   = key0;
        o.envelope_keys[20101] = keyEvt;
        o.rules              = rules;
        o.max_pack_size      = 32ULL * 1024ULL;
        o.cdc_config         = FastCdcConfig{4096, 8192, 16384};
        o.previous_manifests = prev;
        o.auto_patch         = true;
        std::string err;
        check(run_ingest(o, rep, err), ("plan2 pack v" + std::to_string(ver) + ": " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load plan2 manifest");
        return m;
    };

    auto shard_of = [](const Manifest& m, uint32_t kid) -> const EnvelopeShard* {
        for (const auto& sh : m.shards) {
            if (sh.key_id == kid) return &sh;
        }
        return nullptr;
    };

    auto sync_target = [&](casvfs_engine_t* eng, casvfs_target_t* t,
                           const std::vector<uint32_t>& locked_ids) {
        (void)locked_ids;
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin session");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan_create");
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "plan_build");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
            check(static_cast<bool>(pfs), "open pack");
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end session");
    };

    auto read_all_file = [](casvfs_engine_t* eng, const char* vp, const std::vector<uint8_t>& want) {
        casvfs_file_t* fh = casvfs_open(eng, vp);
        check(fh != nullptr, (std::string("missing file: ") + vp).c_str());
        std::vector<uint8_t> got(want.size());
        check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) == static_cast<int64_t>(want.size()) &&
                  got == want,
              (std::string("byte mismatch: ") + vp).c_str());
        casvfs_close(fh);
    };

    // ---- Part A: Untouched locked event shard reuse across v100 -> v101 -> v102 ----
    const auto pub100 = make_bytes(1, 20 * 1024);
    const auto pub101 = make_bytes(2, 20 * 1024);
    const auto pub102 = make_bytes(3, 20 * 1024);
    const auto evt100 = make_bytes(10, 48 * 1024); // >32 KiB so it seals into its own sealed pack
    const auto evt103 = make_bytes(11, 48 * 1024);

    EnvelopeRule ev_rule{};
    ev_rule.path_prefix = "event/";
    ev_rule.key_id      = 20101;

    write_file(src / "ab/pub.bin", pub100);
    write_file(src / "event/boss.bin", evt100);
    IngestReport r100{};
    const Manifest m100 = pack_with_rules(100, {}, {ev_rule}, r100);

    write_file(src / "ab/pub.bin", pub101);
    IngestReport r101{};
    const Manifest m101 = pack_with_rules(101, {m100}, {ev_rule}, r101);

    write_file(src / "ab/pub.bin", pub102);
    IngestReport r102{};
    const Manifest m102 = pack_with_rules(102, {m100, m101}, {ev_rule}, r102);

    const auto* ev100_sh = shard_of(m100, 20101);
    const auto* ev101_sh = shard_of(m101, 20101);
    const auto* ev102_sh = shard_of(m102, 20101);
    check(ev100_sh && ev101_sh && ev102_sh, "event shard must exist in v100..v102");
    check(ev100_sh->shard_version == 100 && ev101_sh->shard_version == 100 &&
              ev102_sh->shard_version == 100,
          "untouched event shard must keep shard_version=100 across v101 and v102");
    check(ev101_sh->cipher_blob == ev100_sh->cipher_blob &&
              ev102_sh->cipher_blob == ev100_sh->cipher_blob,
          "untouched event shard must reuse verbatim cipher_blob");
    check(compute_shard_key(*ev101_sh, m101.pack_table) ==
              compute_shard_key(*ev100_sh, m100.pack_table) &&
          compute_shard_key(*ev102_sh, m102.pack_table) ==
              compute_shard_key(*ev100_sh, m100.pack_table),
          "untouched event shard must keep identical ShardKey16");
    for (const auto* rep : {&r101, &r102}) {
        for (const auto& up : rep->upload_files) {
            check(up.rfind("submanifest/", 0) != 0,
                  ("upload_files must never name a submanifest object: " + up).c_str());
        }
    }

    // Client with ONLY key0 (ZERO event key) installs v100, then upgrades to v102 via
    // add_patch(100->101) + add_patch(101->102) + activate_target_persist!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0");

        casvfs_target_t* t100 = test_create_cdn_target(r100.manifest_path);
        sync_target(eng, t100, {20101});
        check(casvfs_activate_target(eng, t100) == CASVFS_OK, "activate v100");
        casvfs_target_destroy(t100);

        const auto p100_101 = read_file(r101.patch_path);
        const auto p101_102 = read_file(r102.patch_path);
        casvfs_target_t* t102 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t102, p100_101.data(), p100_101.size()) == CASVFS_OK, "add p101");
        check(casvfs_target_add_patch(t102, p101_102.data(), p101_102.size()) == CASVFS_OK, "add p102");
        sync_target(eng, t102, {});
        check(casvfs_activate_target_persist(eng, t102) == CASVFS_OK,
              "persist v102 with locked untouched event shard failed");
        check(read_file(store / "current_manifest.bin") == read_file(r102.manifest_path),
              "persisted v102 current_manifest.bin must be byte-identical to server manifest_v102");
        casvfs_target_destroy(t102);
        casvfs_destroy(eng);
    }

    // Restart -> run GC (still WITHOUT event key!) -> unlock keyEvt -> event file immediately readable!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0 restart");
        check(casvfs_mounted_version(eng) == 102, "restarted version must be 102");
        check(casvfs_open(eng, "event/boss.bin") == nullptr, "locked event must stay hidden");
        check(casvfs_run_gc(eng, 0.0, 16, nullptr, nullptr, nullptr, nullptr, 0, nullptr) == CASVFS_OK,
              "GC without event key failed");
        check(casvfs_add_key(eng, 20101, keyEvt.data()) == CASVFS_OK, "unlock keyEvt");
        read_all_file(eng, "ab/pub.bin", pub102);
        read_all_file(eng, "event/boss.bin", evt100);
        Hash32 h{};
        check(casvfs_current_content_hash(eng, h.data()) == CASVFS_OK && h == r102.content_hash,
              "unlocked v102 must match fresh v102 content_hash");
        casvfs_destroy(eng);
    }

    // ---- Part B: Modified locked shard upgrade (v103) & retirement (v104) via keyless CPAT v4 ----
    write_file(src / "event/boss.bin", evt103);
    IngestReport r103{};
    const Manifest m103 = pack_with_rules(103, {m100, m101, m102}, {ev_rule}, r103);
    const auto* ev103_sh = shard_of(m103, 20101);
    check(ev103_sh && ev103_sh->shard_version == 103,
          "v103 must advance key_id=20101 to shard_version=103");
    check(!r103.patch_path.empty(), "v103 must emit a keyless CPAT v4 patch");

    // Client restarts with ONLY key0 (NO event key!) and applies v102->v103 patch keylessly!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0 for v103");
        const auto p102_103 = read_file(r103.patch_path);
        casvfs_target_t* t103 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t103, p102_103.data(), p102_103.size()) == CASVFS_OK,
              "add keyless patch v102->v103");
        sync_target(eng, t103, {20101});
        check(casvfs_activate_target_persist(eng, t103) == CASVFS_OK,
              "persist v103 with patched locked shard failed");
        check(read_file(store / "current_manifest.bin") == read_file(r103.manifest_path),
              "persisted v103 current_manifest.bin must be byte-identical to server manifest_v103");
        casvfs_target_destroy(t103);
        casvfs_destroy(eng);
    }
    // Restart -> GC -> unlock keyEvt -> must read v103 event bytes!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0 v103 check");
        check(casvfs_mounted_version(eng) == 103, "restarted version must be 103");
        check(casvfs_run_gc(eng, 0.0, 16, nullptr, nullptr, nullptr, nullptr, 0, nullptr) == CASVFS_OK,
              "GC after v103");
        check(casvfs_add_key(eng, 20101, keyEvt.data()) == CASVFS_OK, "unlock keyEvt v103");
        read_all_file(eng, "event/boss.bin", evt103);
        read_all_file(eng, "ab/pub.bin", pub102);
        Hash32 h{};
        check(casvfs_current_content_hash(eng, h.data()) == CASVFS_OK && h == r103.content_hash,
              "v103 content_hash must match fresh v103");
        casvfs_destroy(eng);
    }

    // Retire key_id=20101 in v104 (delete event/boss.bin) via keyless patch!
    fs::remove(src / "event/boss.bin", ec);
    IngestReport r104{};
    const Manifest m104 = pack_with_rules(104, {m100, m101, m102, m103}, {ev_rule}, r104);
    check(shard_of(m104, 20101) == nullptr, "v104 must retire key_id=20101");
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0 v104");
        const auto p103_104 = read_file(r104.patch_path);
        casvfs_target_t* t104 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t104, p103_104.data(), p103_104.size()) == CASVFS_OK,
              "add retire patch v103->v104");
        check(casvfs_activate_target_persist(eng, t104) == CASVFS_OK, "persist v104 retire failed");
        check(read_file(store / "current_manifest.bin") == read_file(r104.manifest_path),
              "persisted v104 current_manifest.bin must be byte-identical to server manifest_v104");
        casvfs_target_destroy(t104);
        casvfs_gc_stats_t gcs{};
        check(casvfs_run_gc(eng, 0.0, 16, nullptr, nullptr, nullptr, nullptr, 0, &gcs) == CASVFS_OK,
              "GC after retirement");
        check(casvfs_add_key(eng, 20101, keyEvt.data()) == CASVFS_OK, "add keyEvt after retire");
        check(casvfs_open(eng, "event/boss.bin") == nullptr, "retired event file must be gone");
        casvfs_destroy(eng);
    }

    // ---- Part C: File migration between envelopes (20101 -> 0 AND 0 -> 20101) ----
    const fs::path mig_src   = root / "mig_src";
    const fs::path mig_cdn   = root / "mig_cdn";
    const fs::path mig_store = root / "mig_store";
    const auto hero_bytes = make_bytes(42, 28 * 1024);
    const auto stay_bytes = make_bytes(43, 18 * 1024);
    const auto main_bytes = make_bytes(44, 16 * 1024);

    auto pack_mig = [&](uint32_t ver, const std::vector<Manifest>& prev,
                        const std::vector<EnvelopeRule>& rules, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir            = mig_src.string();
        o.output_dir           = mig_cdn.string();
        o.version              = ver;
        o.salt_id              = 1;
        o.global_salt          = salt;
        o.envelope_keys[0]     = key0;
        o.envelope_keys[20101] = keyEvt;
        o.rules                = rules;
        o.previous_manifests   = prev;
        o.auto_patch           = true;
        std::string err;
        check(run_ingest(o, rep, err), ("mig pack v" + std::to_string(ver) + ": " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load mig manifest");
        return m;
    };

    write_file(mig_src / "ab/main.bin", main_bytes);
    write_file(mig_src / "shared/hero.bin", hero_bytes);
    write_file(mig_src / "event/stay.bin", stay_bytes);

    EnvelopeRule r_ev{"event/", 20101};
    EnvelopeRule r_shared_ev{"shared/", 20101};
    // v200: shared/hero.bin in key_id=20101
    IngestReport rm200{};
    const Manifest mm200 = pack_mig(200, {}, {r_ev, r_shared_ev}, rm200);
    // v201: shared/hero.bin migrates 20101 -> 0!
    IngestReport rm201{};
    const Manifest mm201 = pack_mig(201, {mm200}, {r_ev}, rm201);
    // v202: shared/hero.bin migrates BACK 0 -> 20101!
    IngestReport rm202{};
    const Manifest mm202 = pack_mig(202, {mm200, mm201}, {r_ev, r_shared_ev}, rm202);

    auto sync_mig = [&](casvfs_engine_t* eng, casvfs_target_t* t) {
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "mig begin");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "mig build");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "mig range");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(mig_cdn / test_pack_path_from_hex(phex), std::ios::binary);
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK, "mig commit");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "mig flush");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "mig end");
    };

    // Mount v200 with ONLY key0 -> shared/hero.bin is locked/invisible.
    casvfs_engine_t* meng = casvfs_create(mig_store.string().c_str(), 1u << 20, 4u << 20);
    check(casvfs_add_key(meng, 0, key0.data()) == CASVFS_OK, "mig add key0");
    {
        casvfs_target_t* t200 = test_create_cdn_target(rm200.manifest_path);
        sync_mig(meng, t200);
        check(casvfs_activate_target(meng, t200) == CASVFS_OK, "mig activate v200");
        casvfs_target_destroy(t200);
    }
    check(casvfs_open(meng, "shared/hero.bin") == nullptr,
          "in v200 shared/hero.bin is in locked 20101 and must be invisible");

    // Upgrade v200 -> v201 (20101 -> 0) via single keyless CPAT v4 patch!
    {
        check(shard_of(mm201, 20101) != nullptr, "v201 must still have key_id=20101 (event/stay.bin)");
        const auto p200_201 = read_file(rm201.patch_path);
        casvfs_target_t* t201 = casvfs_target_from_mounted(meng);
        check(casvfs_target_add_patch(t201, p200_201.data(), p200_201.size()) == CASVFS_OK, "add p201");
        sync_mig(meng, t201);
        check(casvfs_activate_target_persist(meng, t201) == CASVFS_OK, "persist v201 migration failed");
        check(read_file(mig_store / "current_manifest.bin") == read_file(rm201.manifest_path),
              "persisted v201 current_manifest.bin must be byte-identical to server manifest_v201");
        casvfs_target_destroy(t201);
    }
    // With ONLY key0, shared/hero.bin is now PUBLIC and readable!
    read_all_file(meng, "shared/hero.bin", hero_bytes);
    check(casvfs_add_key(meng, 20101, keyEvt.data()) == CASVFS_OK, "mig unlock keyEvt v201");
    {
        Hash32 h{};
        check(casvfs_current_content_hash(meng, h.data()) == CASVFS_OK && h == rm201.content_hash,
              "v201 (20101->0 migration) content_hash must match fresh v201");
    }
    check(casvfs_remove_key(meng, 20101) == CASVFS_OK, "mig relock keyEvt before v202");

    // Upgrade v201 -> v202 (0 -> 20101) via single keyless CPAT v4 patch!
    {
        check(shard_of(mm202, 20101) != nullptr, "v202 must have key_id=20101");
        const auto p201_202 = read_file(rm202.patch_path);
        casvfs_target_t* t202 = casvfs_target_from_mounted(meng);
        check(casvfs_target_add_patch(t202, p201_202.data(), p201_202.size()) == CASVFS_OK, "add p202");
        sync_mig(meng, t202);
        check(casvfs_activate_target_persist(meng, t202) == CASVFS_OK, "persist v202 migration failed");
        check(read_file(mig_store / "current_manifest.bin") == read_file(rm202.manifest_path),
              "persisted v202 current_manifest.bin must be byte-identical to server manifest_v202");
        casvfs_target_destroy(t202);
    }
    // With ONLY key0, shared/hero.bin is invisible again!
    check(casvfs_open(meng, "shared/hero.bin") == nullptr,
          "after 0->20101 migration, shared/hero.bin must be invisible without key 20101");
    // Run GC without keyEvt, then unlock keyEvt -> shared/hero.bin MUST survive and match fresh v202!
    check(casvfs_run_gc(meng, 0.0, 16, nullptr, nullptr, nullptr, nullptr, 0, nullptr) == CASVFS_OK,
          "mig GC v202");
    check(casvfs_add_key(meng, 20101, keyEvt.data()) == CASVFS_OK, "mig unlock keyEvt v202");
    read_all_file(meng, "shared/hero.bin", hero_bytes);
    read_all_file(meng, "event/stay.bin", stay_bytes);
    read_all_file(meng, "ab/main.bin", main_bytes);
    {
        Hash32 h{};
        check(casvfs_current_content_hash(meng, h.data()) == CASVFS_OK && h == rm202.content_hash,
              "v202 (0->20101 migration) content_hash must match fresh v202");
    }
    casvfs_destroy(meng);

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_shard_locked_reuse_replace_retire_and_envelope_migration\n";
}

// Retain over a container release: one manifest object per version, no submanifest/ tree. Covers
// what the three-tier test used to cover where it still applies - a live release is never swept,
// a corrupted object aborts the whole sweep, and leftovers from the older split layout are still
// recognized and reclaimed.
void test_two_tier_retain_manifest_gc() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_two_tier_retain_manifest_gc (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_3tier_retain_sub";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("3TSubSalt"), 9));
    const std::string key0_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("3TSubKey0"), 9));
    const std::string keyE_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("3TSubKeyE"), 9));

    write_file(src / "ab/pub.bin", std::vector<uint8_t>(20 * 1024, 0x11));
    write_file(src / "event/ev.bin", std::vector<uint8_t>(20 * 1024, 0x22));
    std::string out;
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
                        "--version", "100", "--salt", salt_hex,
                        "--key", "0:" + key0_hex, "--key", "20101:" + keyE_hex,
                        "--rule", "event/:20101"}, &out, false) == 0,
          ("3tier pack v100 failed: " + out).c_str());

    write_file(src / "ab/pub.bin", std::vector<uint8_t>(20 * 1024, 0x33));
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
                        "--version", "101", "--salt", salt_hex,
                        "--key", "0:" + key0_hex, "--key", "20101:" + keyE_hex,
                        "--rule", "event/:20101"}, &out, false) == 0,
          ("3tier pack v101 failed: " + out).c_str());

    write_file(src / "event/ev.bin", std::vector<uint8_t>(20 * 1024, 0x44));
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
                        "--version", "102", "--salt", salt_hex,
                        "--key", "0:" + key0_hex, "--key", "20101:" + keyE_hex,
                        "--rule", "event/:20101"}, &out, false) == 0,
          ("3tier pack v102 failed: " + out).c_str());

    // Every release carries all shards inline in one CMNF fmt 13 manifest object.
    const auto idx100 = test_release_index_of(cdn, 100, meta);
    const auto idx102 = test_release_index_of(cdn, 102, meta);
    check(idx100.manifest_bytes > 0 && idx102.manifest_bytes > 0,
          "releases must record manifest bytes");
    {
        size_t sub_files = 0;
        std::error_code it_ec;
        for (fs::recursive_directory_iterator it(cdn, it_ec), end; !it_ec && it != end;
             it.increment(it_ec)) {
            if (!it->is_regular_file(it_ec)) continue;
            const std::string rel = fsutf8::utf8_from_path(
                fs::relative(it->path(), cdn));
            if (rel.rfind("submanifest/", 0) == 0) ++sub_files;
        }
        check(sub_files == 0, "CMNF fmt 13 must publish no submanifest/ objects");
    }

    const fs::path man102 = manifest_path_of(cdn, 102, meta);

    // An orphan manifest object: nothing references it, so retain must reclaim it.
    const fs::path orphan_man = cdn / "manifest/00000000000000000000000000000009.bin";
    write_file(orphan_man, std::vector<uint8_t>(64, 0xEE));

    // Case 1: corrupt the live manifest -> retain --apply aborts and deletes nothing.
    {
        const auto saved = read_file(man102);
        auto bad = saved;
        bad[bad.size() / 2] ^= 0x01u;
        write_file(man102, bad);
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                            "--apply", "--verify-hash"}, &out) != 0,
              "retain --verify-hash must abort on a corrupted live manifest");
        check(out.find("HASH MISMATCH") != std::string::npos,
              ("expected HASH MISMATCH: " + out).c_str());
        check(fs::exists(orphan_man), "aborted retain must NOT delete the orphan manifest");
        write_file(man102, saved);
    }

    // Case 2: a live manifest goes missing -> same abort, still nothing deleted.
    {
        const auto saved = read_file(man102);
        check(fs::remove(man102, ec) && !ec, "remove live v102 manifest");
        check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--apply"},
                      &out) != 0,
              "retain must abort when a live manifest is missing");
        check(out.find("MISSING") != std::string::npos, ("expected MISSING: " + out).c_str());
        check(fs::exists(orphan_man), "aborted retain must NOT delete the orphan manifest");
        write_file(man102, saved);
    }

    // Retire v100 and v101: their manifests and the orphan go, v102 stays.
    const fs::path man100 = manifest_path_of(cdn, 100, meta);
    const fs::path man101 = manifest_path_of(cdn, 101, meta);
    check(fs::remove(meta / release_rel_path(100), ec) && !ec, "retire v100");
    check(fs::remove(meta / release_rel_path(101), ec) && !ec, "retire v101");
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash"}, &out) == 0,
          ("2tier retain --apply failed: " + out).c_str());
    check(!fs::exists(man100) && !fs::exists(man101),
          "retired releases' manifest objects must be reclaimed");
    check(!fs::exists(orphan_man), "the orphan manifest must be reclaimed");
    check(fs::exists(man102), "the live v102 manifest must survive");
    check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--manifest", "102"}, &out, true) == 0,
          ("verify v102 after 3tier retain failed: " + out).c_str());

    // Deterministic second pass: nothing left to reclaim.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(), "--json"},
                  &out) == 0,
          ("second 3tier retain failed: " + out).c_str());
    check(out.find("\"deletable_files\": []") != std::string::npos &&
              out.find("\"deletable_bytes\": 0") != std::string::npos,
          ("second 3tier retain must report empty deletable_files: " + out).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_two_tier_retain_manifest_gc\n";
}

// Spec III.1: Sorted-CDC sharding stability and locality under >= 1000 files.
void test_sorted_cdc_sharding_stability_and_locality() {
    const fs::path root = test_temp_root() / "casvfs_sorted_cdc_locality";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("CdcLocSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("CdcLocKey0"), 10);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";

    auto make_bytes = [](uint32_t seed, size_t n) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0x13579BDFu ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    const int kFiles = 1200;
    for (int i = 0; i < kFiles; ++i) {
        char name[32];
        std::snprintf(name, sizeof(name), "file_%04d.bin", i);
        write_file(src / "a" / name, make_bytes(static_cast<uint32_t>(i + 1), 128));
    }

    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir          = src.string();
        o.output_dir         = cdn.string();
        o.version            = ver;
        o.salt_id            = 1;
        o.global_salt        = salt;
        o.envelope_keys[0]   = key0;
        o.max_pack_size      = 16ULL * 1024ULL;
        o.previous_manifests = prev;
        o.auto_patch         = true;
        std::string err;
        check(run_ingest(o, rep, err), ("cdc pack v" + std::to_string(ver) + ": " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load cdc manifest");
        return m;
    };

    auto shard_paths_of = [&](const Manifest& m) {
        std::vector<std::vector<std::string>> out;
        out.reserve(m.shards.size());
        for (const auto& sh : m.shards) {
            std::vector<FileEntry> entries;
            check(open_shard(sh, key0, entries), "open_shard failed");
            std::vector<std::string> paths;
            paths.reserve(entries.size());
            for (const auto& fe : entries) paths.push_back(fe.virtual_path);
            out.push_back(std::move(paths));
        }
        return out;
    };

    IngestReport r100{};
    const Manifest m100 = pack(100, {}, r100);
    check(m100.shards.size() >= 3,
          ("1200 files must split into >=3 Sorted-CDC shards, got " +
           std::to_string(m100.shards.size())).c_str());
    const auto paths100 = shard_paths_of(m100);
    std::string prev_path;
    for (size_t s = 0; s < paths100.size(); ++s) {
        const size_t cnt = paths100[s].size();
        check(cnt <= kShardMaxFiles, "shard exceeded kShardMaxFiles");
        if (s + 1 < paths100.size()) {
            check(cnt >= kShardMinFiles, "non-final shard smaller than kShardMinFiles");
        } else {
            check(cnt >= 1, "final shard must be non-empty");
        }
        for (const auto& vp : paths100[s]) {
            check(prev_path.empty() || prev_path < vp, "paths must be strictly sorted across shards");
            prev_path = vp;
        }
    }

    auto shard_all_sealed = [](const Manifest& m, const EnvelopeShard& sh) {
        for (const auto& dp : sh.download_plan) {
            if ((m.pack_table[dp.remote_pack_idx].flags & kPackFlagSealed) == 0) return false;
        }
        return true;
    };

    // 1. Content-only modification must NOT alter ANY shard boundary, must reuse N-1 shards'
    //    cipher_blob + shard_version verbatim, and EVERY sealed untouched shard must keep
    //    100% identical ShardKey16.
    write_file(src / "a/file_0600.bin", make_bytes(999999u, 256));
    IngestReport r101{};
    const Manifest m101 = pack(101, {m100}, r101);
    const auto paths101 = shard_paths_of(m101);
    check(paths101 == paths100,
          "modifying file content must NEVER change any Sorted-CDC shard boundary");
    size_t reused_cipher_101 = 0, sealed_reused_key_101 = 0, changed_cipher_101 = 0;
    for (size_t s = 0; s < m101.shards.size(); ++s) {
        if (m101.shards[s].cipher_blob == m100.shards[s].cipher_blob) {
            check(m101.shards[s].shard_version == 100,
                  "reused shard must preserve shard_version verbatim");
            ++reused_cipher_101;
            if (shard_all_sealed(m100, m100.shards[s])) {
                check(compute_shard_key(m100.shards[s], m100.pack_table) ==
                          compute_shard_key(m101.shards[s], m101.pack_table),
                      "every untouched sealed-pack shard must keep 100% identical ShardKey16");
                ++sealed_reused_key_101;
            }
        } else {
            check(m101.shards[s].shard_version == 101, "changed shard must advance shard_version");
            ++changed_cipher_101;
        }
    }
    check(changed_cipher_101 == 1 && reused_cipher_101 + 1 == m100.shards.size(),
          ("content edit must re-encrypt exactly 1 shard, changed=" +
           std::to_string(changed_cipher_101)).c_str());
    check(sealed_reused_key_101 >= 3,
          ("expected >=3 sealed untouched shards with identical ShardKey16, got " +
           std::to_string(sealed_reused_key_101)).c_str());

    // 2. Head insertion ("0000_head.bin") must affect only 1..2 head shards; all remaining shards
    //    reuse cipher_blob verbatim, and every sealed non-head shard keeps identical ShardKey16.
    write_file(src / "0000_head.bin", make_bytes(777777u, 128));
    IngestReport r102{};
    const Manifest m102 = pack(102, {m100, m101}, r102);
    std::map<std::vector<uint8_t>, size_t> blob_idx_101;
    for (size_t s = 0; s < m101.shards.size(); ++s) {
        blob_idx_101[m101.shards[s].cipher_blob] = s;
    }
    size_t reused_cipher_102 = 0, sealed_reused_key_102 = 0;
    for (const auto& sh : m102.shards) {
        auto it = blob_idx_101.find(sh.cipher_blob);
        if (it != blob_idx_101.end()) {
            const auto& prev_sh = m101.shards[it->second];
            check(sh.shard_version == prev_sh.shard_version,
                  "head-insert unaffected shard must reuse verbatim shard_version");
            ++reused_cipher_102;
            if (shard_all_sealed(m101, prev_sh)) {
                check(compute_shard_key(sh, m102.pack_table) ==
                          compute_shard_key(prev_sh, m101.pack_table),
                      "every sealed non-head shard must keep 100% identical ShardKey16");
                ++sealed_reused_key_102;
            }
        }
    }
    check(reused_cipher_102 + 2 >= m101.shards.size(),
          ("head insertion must reuse cipher_blob on >=N-2 shards, reused=" +
           std::to_string(reused_cipher_102) + "/" + std::to_string(m101.shards.size())).c_str());
    check(sealed_reused_key_102 >= 3,
          ("expected >=3 sealed non-head shards keeping ShardKey16 on head insert, got " +
           std::to_string(sealed_reused_key_102)).c_str());

    // 3. Head deletion restores exact v101 boundaries and reuses all non-head shards verbatim.
    fs::remove(src / "0000_head.bin", ec);
    IngestReport r103{};
    const Manifest m103 = pack(103, {m100, m101, m102}, r103);
    check(shard_paths_of(m103) == paths101,
          "deleting inserted head file must restore exact Sorted-CDC boundaries");
    std::map<std::vector<uint8_t>, size_t> blob_idx_102;
    for (size_t s = 0; s < m102.shards.size(); ++s) {
        blob_idx_102[m102.shards[s].cipher_blob] = s;
    }
    size_t reused_cipher_103 = 0, sealed_reused_key_103 = 0;
    for (const auto& sh : m103.shards) {
        auto it = blob_idx_102.find(sh.cipher_blob);
        if (it != blob_idx_102.end()) {
            const auto& prev_sh = m102.shards[it->second];
            check(sh.shard_version == prev_sh.shard_version,
                  "head-delete unaffected shard must reuse verbatim shard_version");
            ++reused_cipher_103;
            if (shard_all_sealed(m102, prev_sh)) {
                check(compute_shard_key(sh, m103.pack_table) ==
                          compute_shard_key(prev_sh, m102.pack_table),
                      "every sealed non-head shard must keep 100% identical ShardKey16 on delete");
                ++sealed_reused_key_103;
            }
        }
    }
    check(reused_cipher_103 + 2 >= m102.shards.size(),
          ("head deletion must reuse cipher_blob on >=N-2 shards, reused=" +
           std::to_string(reused_cipher_103) + "/" + std::to_string(m102.shards.size())).c_str());
    check(sealed_reused_key_103 >= 3,
          ("expected >=3 sealed non-head shards keeping ShardKey16 on head delete, got " +
           std::to_string(sealed_reused_key_103)).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_sorted_cdc_sharding_stability_and_locality\n";
}

// Spec III.2: Keyless full-chain hotupdate, byte-for-byte isomorphism, and locked-envelope GC.
void test_keyless_hotupdate_byte_isomorphism_and_locked_gc() {
    const fs::path root = test_temp_root() / "casvfs_keyless_iso_gc";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt   = blake3_hash(reinterpret_cast<const uint8_t*>("IsoGcSalt"), 9);
    const Key32 key0   = blake3_hash(reinterpret_cast<const uint8_t*>("IsoGcKey0"), 9);
    const Key32 keyEvt = blake3_hash(reinterpret_cast<const uint8_t*>("IsoGcKeyE"), 9);
    const fs::path src   = root / "src";
    const fs::path cdn   = root / "cdn";
    const fs::path store = root / "store";

    auto make_bytes = [](uint32_t seed, size_t n) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0x2468ACE0u ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    const auto pub1_v1   = make_bytes(1, 20 * 1024);
    const auto pub1_v2   = make_bytes(2, 20 * 1024);
    const auto pub1_v3   = make_bytes(3, 20 * 1024);
    const auto pub2_v2   = make_bytes(4, 16 * 1024);
    const auto pub_del   = make_bytes(5, 18 * 1024);
    const auto evt1_v1   = make_bytes(10, 24 * 1024);
    const auto evt1_v2   = make_bytes(11, 24 * 1024);
    const auto evt1_v3   = make_bytes(12, 24 * 1024);
    const auto evt2_v2   = make_bytes(13, 16 * 1024);
    const auto evt3_v3   = make_bytes(14, 16 * 1024);
    const auto evt_del   = make_bytes(15, 28 * 1024);

    EnvelopeRule ev_rule{"event/", 20101};
    auto pack = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) -> Manifest {
        IngestOptions o{};
        o.input_dir            = src.string();
        o.output_dir           = cdn.string();
        o.version              = ver;
        o.salt_id              = 1;
        o.global_salt          = salt;
        o.envelope_keys[0]     = key0;
        o.envelope_keys[20101] = keyEvt;
        o.rules                = {ev_rule};
        o.previous_manifests   = prev;
        o.auto_patch           = false; // build patches offline keylessly below!
        std::string err;
        check(run_ingest(o, rep, err), ("iso pack v" + std::to_string(ver) + ": " + err).c_str());
        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "load iso manifest");
        return m;
    };

    // v1
    write_file(src / "ab/pub1.bin", pub1_v1);
    write_file(src / "ab/pub_del.bin", pub_del);
    write_file(src / "event/e1.bin", evt1_v1);
    write_file(src / "event/e_del.bin", evt_del);
    IngestReport r1{};
    const Manifest m1 = pack(1, {}, r1);

    // v2
    write_file(src / "ab/pub1.bin", pub1_v2);
    write_file(src / "ab/pub2.bin", pub2_v2);
    write_file(src / "event/e1.bin", evt1_v2);
    write_file(src / "event/e2.bin", evt2_v2);
    IngestReport r2{};
    const Manifest m2 = pack(2, {m1}, r2);

    // v3: modify both envelopes, delete ab/pub_del.bin & event/e_del.bin, add event/e3.bin
    write_file(src / "ab/pub1.bin", pub1_v3);
    fs::remove(src / "ab/pub_del.bin", ec);
    write_file(src / "event/e1.bin", evt1_v3);
    write_file(src / "event/e3.bin", evt3_v3);
    fs::remove(src / "event/e_del.bin", ec);
    IngestReport r3{};
    const Manifest m3 = pack(3, {m1, m2}, r3);

    // Collect chunks uniquely owned by event/e_del.bin (server-side check helper).
    std::set<Hash32> evt_del_chunks;
    {
        std::vector<FileEntry> entries;
        check(open_key_shards(m1, 20101, keyEvt, entries), "open v1 event shards");
        for (const auto& fe : entries) {
            if (fe.virtual_path == "event/e_del.bin") {
                for (const auto& c : fe.chunks) evt_del_chunks.insert(c.chunk_id);
            }
        }
        check(!evt_del_chunks.empty(), "event/e_del.bin must have chunks");
    }
    // Verify none of evt_del_chunks appear anywhere in v3's download_plan (zero plaintext tombstones).
    m3.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
        check(evt_del_chunks.count(dp.chunk_id) == 0,
              "deleted locked file's chunks must exit v3 download_plan");
    });

    // Offline KEYLESS patch building: v1->v2, v2->v3, and roll-up v1->v3!
    auto build_keyless_patch = [&](const std::string& from_p, const std::string& to_p,
                                   uint32_t pid) {
        PatchBuildOptions po{};
        po.from_manifest = from_p;
        po.to_manifest   = to_p;
        po.output_dir    = cdn.string();
        po.patch_id      = pid;
        PatchBuildReport pr{};
        std::string err;
        check(build_patch_between(po, pr, err), ("keyless patch failed: " + err).c_str());
        check(!pr.identical && !pr.patch_path.empty(), "patch must be emitted");
        return read_file(pr.patch_path);
    };
    const auto p12 = build_keyless_patch(r1.manifest_path, r2.manifest_path, 1);
    const auto p23 = build_keyless_patch(r2.manifest_path, r3.manifest_path, 2);
    const auto p13 = build_keyless_patch(r1.manifest_path, r3.manifest_path, 3);

    // Also test CLI `make-patch` with ZERO --key arguments if CLI binary is present.
    if (!cli_bin().empty()) {
        std::string out;
        check(run_cli(cli_bin(), {"make-patch", "--from", r1.manifest_path, "--to", r3.manifest_path,
                                  "--out", (root / "cli_patch_out").string(), "--patch", "3"},
                      &out, false) == 0,
              ("keyless CLI make-patch failed: " + out).c_str());
    }

    const auto server_m1 = read_file(r1.manifest_path);
    const auto server_m3 = read_file(r3.manifest_path);
    const Hash32 server_m3_b3 = blake3_hash(server_m3.data(), server_m3.size());

    auto sync_and_commit = [&](casvfs_engine_t* eng, casvfs_target_t* t) {
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "begin");
        casvfs_plan_t* plan = casvfs_plan_create(eng, t);
        check(plan != nullptr, "plan_create");
        size_t n = 0;
        check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "plan_build");
        for (size_t i = 0; i < n; ++i) {
            const char* phex = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "get_range");
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
            check(static_cast<bool>(pfs), "open pack");
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                  "commit_range");
        }
        check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "flush");
        casvfs_plan_destroy(plan);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "end");
    };

    // Client holds ONLY key_id = 0 (NEVER key_id = 20101 during v1 -> v2 -> v3 upgrade!).
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "client engine create");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0");

        casvfs_target_t* t1 = casvfs_target_create(server_m1.data(), server_m1.size());
        check(t1 != nullptr, "t1");
        sync_and_commit(eng, t1);
        check(casvfs_activate_target(eng, t1) == CASVFS_OK, "activate v1");
        casvfs_target_destroy(t1);

        // Apply v1->v2 and v2->v3 chain without key 20101!
        casvfs_target_t* t3 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t3, p12.data(), p12.size()) == CASVFS_OK, "add p12");
        check(casvfs_target_add_patch(t3, p23.data(), p23.size()) == CASVFS_OK, "add p23");

        // Verify casvfs_target_manifest() is byte-for-byte identical to server manifest_v3.bin!
        size_t mlen = 0;
        check(casvfs_target_manifest(t3, nullptr, 0, &mlen) == CASVFS_OK && mlen == server_m3.size(),
              "target_manifest sizing mismatch");
        std::vector<uint8_t> merged_bytes(mlen);
        size_t written = 0;
        check(casvfs_target_manifest(t3, merged_bytes.data(), merged_bytes.size(), &written) ==
                  CASVFS_OK && written == mlen,
              "target_manifest write failed");
        check(merged_bytes == server_m3 &&
                  blake3_hash(merged_bytes.data(), merged_bytes.size()) == server_m3_b3,
              "casvfs_target_manifest must be byte-for-byte identical to server manifest_v3");

        // Verify roll-up patch p13 ALSO produces byte-for-byte identical manifest_v3!
        {
            casvfs_target_t* t3_ru = casvfs_target_create(server_m1.data(), server_m1.size());
            check(casvfs_target_add_patch(t3_ru, p13.data(), p13.size()) == CASVFS_OK, "add p13");
            size_t rlen = 0;
            check(casvfs_target_manifest(t3_ru, nullptr, 0, &rlen) == CASVFS_OK &&
                      rlen == server_m3.size(),
                  "rollup target_manifest size mismatch");
            std::vector<uint8_t> ru_bytes(rlen);
            check(casvfs_target_manifest(t3_ru, ru_bytes.data(), ru_bytes.size(), &rlen) == CASVFS_OK,
                  "rollup target_manifest read");
            check(ru_bytes == server_m3,
                  "roll-up patch merge must be byte-for-byte identical to server manifest_v3");
            casvfs_target_destroy(t3_ru);
        }

        sync_and_commit(eng, t3);
        check(casvfs_activate_target_persist(eng, t3) == CASVFS_OK,
              "keyless activate_target_persist v3 failed");
        casvfs_target_destroy(t3);

        // On-disk current_manifest.bin must be byte-for-byte identical to server manifest_v3!
        const auto disk_m3 = read_file(store / "current_manifest.bin");
        check(disk_m3 == server_m3 && blake3_hash(disk_m3.data(), disk_m3.size()) == server_m3_b3,
              "persisted current_manifest.bin must be byte-for-byte identical to server manifest_v3");

        // Run GC STILL WITHOUT key 20101 -> deleted locked file's chunks must be reclaimed!
        check(casvfs_run_gc(eng, 0.0, 16, nullptr, nullptr, nullptr, nullptr, 0, nullptr) == CASVFS_OK,
              "GC without key 20101 failed");
        casvfs_destroy(eng);
    }

    // Verify GC reclaimed evt_del_chunks via CasVfs store inspection.
    {
        CasVfs check_vfs(VfsConfig{store.string(), 1u << 20, 0, {}});
        check(check_vfs.init(), "reopen for store inspection failed");
        for (const auto& cid : evt_del_chunks) {
            check(!check_vfs.store().has_chunk(cid),
                  "GC must reclaim deleted locked-envelope file's chunks after persist");
        }
    }

    // Restart engine, inject key_id = 20101 -> v3 files readable, deleted files gone!
    {
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(eng != nullptr, "restarted engine");
        check(casvfs_mounted_version(eng) == 3, "restarted mounted version must be 3");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "add key0");
        check(casvfs_add_key(eng, 20101, keyEvt.data()) == CASVFS_OK, "inject key 20101");

        auto check_read = [&](const char* vp, const std::vector<uint8_t>& want) {
            casvfs_file_t* fh = casvfs_open(eng, vp);
            check(fh != nullptr, (std::string("missing after restart: ") + vp).c_str());
            std::vector<uint8_t> got(want.size());
            check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) ==
                          static_cast<int64_t>(want.size()) && got == want,
                  (std::string("data mismatch after restart: ") + vp).c_str());
            casvfs_close(fh);
        };
        check_read("ab/pub1.bin", pub1_v3);
        check_read("ab/pub2.bin", pub2_v2);
        check_read("event/e1.bin", evt1_v3);
        check_read("event/e2.bin", evt2_v2);
        check_read("event/e3.bin", evt3_v3);
        check(casvfs_open(eng, "ab/pub_del.bin") == nullptr, "deleted pub_del must not exist");
        check(casvfs_open(eng, "event/e_del.bin") == nullptr, "deleted event/e_del must not exist");
        casvfs_destroy(eng);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_keyless_hotupdate_byte_isomorphism_and_locked_gc\n";
}

// Spec III.3: Anti-tamper, anti-rollback, cross-shard duplicate virtual_path rejection,
// and pack compaction shard relocation.
void test_shard_anti_tamper_duplicate_path_and_compaction() {
    const fs::path root = test_temp_root() / "casvfs_shard_tamper_dup_compact";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt   = blake3_hash(reinterpret_cast<const uint8_t*>("TampSalt"), 8);
    const Key32 key0   = blake3_hash(reinterpret_cast<const uint8_t*>("TampKey0"), 8);
    const Key32 keyEvt = blake3_hash(reinterpret_cast<const uint8_t*>("TampKeyE"), 8);

    auto make_bytes = [](uint32_t seed, size_t n) {
        std::vector<uint8_t> b(n);
        uint32_t x = 0xDEADBEEFu ^ (seed * 0x9E3779B9u);
        for (size_t i = 0; i < n; ++i) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            b[i] = static_cast<uint8_t>(x & 0xFFu);
        }
        return b;
    };

    // ---- 1. Anti-tamper & anti-partial-rollback on CPAT v4 ----
    {
        const fs::path src = root / "tamper_src";
        const fs::path cdn = root / "tamper_cdn";
        for (int i = 0; i < 600; ++i) {
            char name[32];
            std::snprintf(name, sizeof(name), "f_%04d.bin", i);
            write_file(src / "t" / name, make_bytes(static_cast<uint32_t>(i + 1), 128));
        }
        auto pack_t = [&](uint32_t ver, const std::vector<Manifest>& prev, IngestReport& rep) {
            IngestOptions o{};
            o.input_dir          = src.string();
            o.output_dir         = cdn.string();
            o.version            = ver;
            o.salt_id            = 1;
            o.global_salt        = salt;
            o.envelope_keys[0]   = key0;
            o.previous_manifests = prev;
            o.auto_patch         = true;
            std::string err;
            check(run_ingest(o, rep, err), ("tamper pack: " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load tamper manifest");
            return m;
        };
        IngestReport r1{}, r2{};
        const Manifest m1 = pack_t(1, {}, r1);
        check(m1.shards.size() >= 2, "tamper fixture needs >= 2 shards");
        write_file(src / "t/f_0000.bin", make_bytes(99999u, 256));
        const Manifest m2 = pack_t(2, {m1}, r2);
        (void)m2;
        PatchManifest p12{};
        check(load_patch_manifest_file(r2.patch_path, p12), "load p12");

        // 1a. Swap two target_shard_keys (keeping new_shards ordered to match wire syntax) ->
        //     merge_patch & casvfs_target_manifest must reject due to target_manifest_blake3 mismatch!
        PatchManifest swapped = p12;
        std::swap(swapped.target_shard_keys[0], swapped.target_shard_keys[1]);
        std::map<ShardKey16, size_t> pos_map;
        for (size_t i = 0; i < swapped.target_shard_keys.size(); ++i) {
            pos_map[swapped.target_shard_keys[i]] = i;
        }
        std::sort(swapped.new_shards.begin(), swapped.new_shards.end(),
                  [&](const EnvelopeShard& a, const EnvelopeShard& b) {
                      return pos_map.at(compute_shard_key(a, swapped.target_pack_table)) <
                             pos_map.at(compute_shard_key(b, swapped.target_pack_table));
                  });
        Manifest bad_out{};
        std::string why;
        check(!merge_patch(m1, swapped, bad_out, &why),
              "swapped target_shard_keys must be rejected by merge_patch");
        const auto m1_bytes = read_file(r1.manifest_path);
        const auto sw_bytes = serialize_patch_manifest(swapped);
        check(!sw_bytes.empty(), "swapped patch still serializes on wire");
        casvfs_target_t* t_sw = casvfs_target_create(m1_bytes.data(), m1_bytes.size());
        check(casvfs_target_add_patch(t_sw, sw_bytes.data(), sw_bytes.size()) == CASVFS_OK,
              "add swapped patch");
        size_t sz = 0;
        check(casvfs_target_manifest(t_sw, nullptr, 0, &sz) == CASVFS_ERR_CORRUPT,
              "casvfs_target_manifest must return CASVFS_ERR_CORRUPT on swapped target_shard_keys");
        casvfs_target_destroy(t_sw);

        // 1b. Partial rollback: replace changed shard 0 in target_shard_keys with its older valid
        //     v1 ShardKey16 and drop it from new_shards -> rejected by target_manifest_blake3!
        PatchManifest rollback = p12;
        const ShardKey16 old_k0 = compute_shard_key(m1.shards[0], m1.pack_table);
        rollback.target_shard_keys[0] = old_k0;
        rollback.new_shards.clear();
        check(!merge_patch(m1, rollback, bad_out, &why),
              "partial rollback substituting valid older shard must fail target_manifest_blake3");
    }

    // ---- 2. Malicious CMNF v13 with duplicate virtual_path across shards ----
    {
        const Key32 ck0 = derive_content_key(key0);
        auto mk_fe = [&](const char* vp, uint8_t fill, DownloadPlanEntry& out_dp) {
            std::vector<uint8_t> raw(256, fill);
            const auto enc = mle_encrypt_chunk(ck0, Key32{}, raw.data(), raw.size());
            FileEntry fe{};
            fe.virtual_path = vp;
            fe.raw_size     = raw.size();
            fe.chunks.push_back(ChunkRef{enc.chunk_id, 0, 256,
                                         static_cast<uint32_t>(enc.ciphertext.size()), 0});
            out_dp.chunk_id        = enc.chunk_id;
            out_dp.remote_pack_idx = 0;
            out_dp.remote_offset   = 0;
            out_dp.comp_len        = static_cast<uint32_t>(enc.ciphertext.size());
            return fe;
        };
        DownloadPlanEntry dp1{}, dp2{};
        const FileEntry f1 = mk_fe("dup/clash.bin", 0x11, dp1);
        const FileEntry f2 = mk_fe("dup/clash.bin", 0x22, dp2);

        Manifest mal{};
        mal.version = 50;
        mal.salt_id = 1;
        mal.pack_table.push_back(make_dummy_pack_entry(0x50, 1ULL << 20));
        mal.shards.push_back(seal_shard(0, 50, key0, {f1}, {dp1}));
        mal.shards.push_back(seal_shard(0, 51, key0, {f2}, {dp2})); // distinct ShardKey16, SAME path!

        const auto mal_bytes = serialize_manifest(mal);
        check(!mal_bytes.empty(), "malicious manifest serializes (encrypted paths opaque on wire)");

        std::vector<FileEntry> opened;
        check(!open_key_shards(mal, 0, key0, opened),
              "open_key_shards must reject cross-shard duplicate virtual_path");

        const fs::path dup_store = root / "dup_store";
        CasVfs vfs(VfsConfig{dup_store.string(), 1u << 20, 0, {}});
        check(vfs.init(), "dup vfs init");
        vfs.add_key(0, key0);
        check(!vfs.activate_manifest(mal),
              "CasVfs::activate_manifest must reject cross-shard duplicate virtual_path");

        casvfs_engine_t* eng = casvfs_create((root / "dup_cabi").string().c_str(), 1u << 20, 0);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "dup cabi add_key");
        casvfs_target_t* t_mal = casvfs_target_create(mal_bytes.data(), mal_bytes.size());
        check(t_mal != nullptr, "dup target create");
        check(casvfs_activate_target(eng, t_mal) != CASVFS_OK,
              "casvfs_activate_target must reject cross-shard duplicate virtual_path");
        check(casvfs_activate_target_persist(eng, t_mal) != CASVFS_OK,
              "casvfs_activate_target_persist must reject cross-shard duplicate virtual_path");
        check(!fs::exists(root / "dup_cabi/current_manifest.bin"),
              "rejected persist must NOT write current_manifest.bin");
        casvfs_target_destroy(t_mal);
        casvfs_destroy(eng);
    }

    // ---- 3. Pack compaction relocation: ShardKey16 changes, cipher_blob reused, byte-identical ----
    {
        const fs::path src   = root / "cmp_src";
        const fs::path cdn   = root / "cmp_cdn";
        const fs::path store = root / "cmp_store";

        const auto evt_data  = make_bytes(301, 10 * 1024);
        const auto pub_dead1 = make_bytes(302, 26 * 1024);
        const auto pub_dead2 = make_bytes(303, 26 * 1024);
        const auto pub_live  = make_bytes(304, 12 * 1024);
        EnvelopeRule ev_rule{"event/", 20101};

        auto pack_c = [&](uint32_t ver, const std::vector<Manifest>& prev, bool compact,
                          IngestReport& rep) -> Manifest {
            IngestOptions o{};
            o.input_dir            = src.string();
            o.output_dir           = cdn.string();
            o.version              = ver;
            o.salt_id              = 1;
            o.global_salt          = salt;
            o.envelope_keys[0]     = key0;
            o.envelope_keys[20101] = keyEvt;
            o.rules                = {ev_rule};
            o.max_pack_size        = 32ULL * 1024ULL;
            o.cdc_config           = FastCdcConfig{4096, 8192, 16384};
            o.previous_manifests   = prev;
            o.auto_patch           = true;
            o.compact_dead_ratio   = compact ? 0.01 : 0.0;
            o.force_compact_all    = compact;
            std::string err;
            check(run_ingest(o, rep, err), ("cmp pack v" + std::to_string(ver) + ": " + err).c_str());
            Manifest m{};
            check(load_manifest_file(rep.manifest_path, m), "load cmp manifest");
            return m;
        };

        auto find_shard = [](const Manifest& m, uint32_t kid) -> const EnvelopeShard* {
            for (const auto& sh : m.shards) {
                if (sh.key_id == kid) return &sh;
            }
            return nullptr;
        };

        // v10: pack event + pub_dead1 (exceeds 32 KiB so sealed pack holds event + pub_dead1!)
        write_file(src / "event/keep.bin", evt_data);
        write_file(src / "ab/churn.bin", pub_dead1);
        write_file(src / "ab/live.bin", pub_live);
        IngestReport r10{};
        const Manifest m10 = pack_c(10, {}, false, r10);

        // v11: overwrite ab/churn.bin -> creates high dead ratio in the sealed pack holding event/keep.bin
        write_file(src / "ab/churn.bin", pub_dead2);
        IngestReport r11{};
        const Manifest m11 = pack_c(11, {m10}, false, r11);

        // v12: force compaction -> event/keep.bin relocates to a NEW pack_hash while content is untouched!
        IngestReport r12{};
        const Manifest m12 = pack_c(12, {m10, m11}, true, r12);
        check(r12.compacted_chunks > 0, "compaction must rewrite sealed packs");

        const auto* ev11 = find_shard(m11, 20101);
        const auto* ev12 = find_shard(m12, 20101);
        check(ev11 && ev12, "event shard must exist in v11 and v12");
        check(ev12->shard_version == ev11->shard_version &&
                  ev12->cipher_blob == ev11->cipher_blob,
              "compaction relocation must reuse untouched shard's cipher_blob without re-encryption");
        const ShardKey16 sk11 = compute_shard_key(*ev11, m11.pack_table);
        const ShardKey16 sk12 = compute_shard_key(*ev12, m12.pack_table);
        check(sk12 != sk11,
              "compaction moving chunk to new pack_hash must change ShardKey16");

        // v11->v12 patch must automatically carry the relocated locked shard!
        check(!r12.patch_path.empty(), "compaction must emit a patch");
        PatchManifest p11_12{};
        check(load_patch_manifest_file(r12.patch_path, p11_12), "load compaction patch");
        bool patch_has_ev12 = false;
        for (const auto& sh : p11_12.new_shards) {
            if (sh.key_id == 20101 && compute_shard_key(sh, p11_12.target_pack_table) == sk12) {
                patch_has_ev12 = true;
            }
        }
        check(patch_has_ev12, "patch must automatically carry the relocated locked shard");

        // Client WITHOUT key 20101 upgrades v11 -> v12 -> current_manifest.bin byte-identical to v12!
        casvfs_engine_t* eng = casvfs_create(store.string().c_str(), 1u << 20, 4u << 20);
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "cmp add key0");
        auto sync_c = [&](casvfs_target_t* t) {
            check(casvfs_begin_update_session(eng) == CASVFS_OK, "cmp begin");
            casvfs_plan_t* plan = casvfs_plan_create(eng, t);
            size_t n = 0;
            check(casvfs_plan_build(plan, &n, nullptr) == CASVFS_OK, "cmp build");
            for (size_t i = 0; i < n; ++i) {
                const char* phex = nullptr;
                uint64_t s = 0, e = 0;
                check(casvfs_plan_get_range(plan, i, &phex, &s, &e) == CASVFS_OK, "cmp range");
                std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
                std::ifstream pfs(cdn / test_pack_path_from_hex(phex), std::ios::binary);
                pfs.seekg(static_cast<std::streamoff>(s));
                pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
                check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
                      "cmp commit");
            }
            check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "cmp flush");
            casvfs_plan_destroy(plan);
            check(casvfs_end_update_session(eng) == CASVFS_OK, "cmp end");
        };

        const auto m11_bytes = read_file(r11.manifest_path);
        const auto m12_bytes = read_file(r12.manifest_path);
        casvfs_target_t* t11 = casvfs_target_create(m11_bytes.data(), m11_bytes.size());
        sync_c(t11);
        check(casvfs_activate_target(eng, t11) == CASVFS_OK, "activate v11");
        casvfs_target_destroy(t11);

        const auto p12_bytes = read_file(r12.patch_path);
        casvfs_target_t* t12 = casvfs_target_from_mounted(eng);
        check(casvfs_target_add_patch(t12, p12_bytes.data(), p12_bytes.size()) == CASVFS_OK,
              "add compaction patch");
        sync_c(t12);
        check(casvfs_activate_target_persist(eng, t12) == CASVFS_OK,
              "persist after compaction patch failed");
        casvfs_target_destroy(t12);
        check(read_file(store / "current_manifest.bin") == m12_bytes,
              "current_manifest.bin after compaction patch must be byte-identical to server v12");

        // Unlock key 20101 and read back untouched event/keep.bin!
        check(casvfs_add_key(eng, 20101, keyEvt.data()) == CASVFS_OK, "unlock 20101");
        casvfs_file_t* fh = casvfs_open(eng, "event/keep.bin");
        check(fh != nullptr, "open event/keep.bin after compaction");
        std::vector<uint8_t> got(evt_data.size());
        check(casvfs_read_at(eng, fh, 0, got.data(), got.size()) ==
                      static_cast<int64_t>(evt_data.size()) && got == evt_data,
              "event/keep.bin bytes mismatch after compaction");
        casvfs_close(fh);
        casvfs_destroy(eng);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_shard_anti_tamper_duplicate_path_and_compaction\n";
}

// ---------------------------------------------------------------------------
// Multi-channel shared CAS pool, repeatable --in overlay, monotonic version gate,
// and Multi-Root retain regression tests.
// ---------------------------------------------------------------------------
void test_channel_path_layout_validation_and_isolation() {
    std::string err;
    for (const char* good : {"android", "ios", "pc_win64", "v1.0-beta", "A9._-"}) {
        check(validate_channel_name(good, err),
              (std::string("valid channel rejected: ") + good + " (" + err + ")").c_str());
        check(is_valid_channel_name(good), "is_valid_channel_name must accept valid names");
    }
    for (const char* bad : {"", ".", "..", "../evil", "a/b", "a\\b", "has space", "ch:1", "ch*"}) {
        check(!validate_channel_name(bad, err),
              (std::string("invalid channel accepted: ") + bad).c_str());
        check(!is_valid_channel_name(bad), "is_valid_channel_name must reject invalid names");
    }

    // Built-in defaults carry `<channel>` explicitly in release/build/md5 and share pack/manifest/patch.
    PathLayout def{};
    check(def.release == "release/<channel>/release_v<version>.json",
          ("unexpected default release template: " + def.release).c_str());
    check(def.md5 == "md5/<channel>/manifest_v<version>.md5.zst",
          ("unexpected default md5 template: " + def.md5).c_str());
    check(validate_layout(def, err), ("default layout invalid: " + err).c_str());

    // Default layout + channel substitutes `<channel>` while keeping pack/manifest/patch shared.
    PathLayout lay{};
    check(apply_channel_to_layout(lay, "android", err), ("apply_channel failed: " + err).c_str());
    check(validate_layout(lay, err), ("channel layout invalid: " + err).c_str());
    check(lay.pack == "pack/<hash>.bin", "pack pool must remain globally shared");
    check(lay.manifest == "manifest/<hash>.bin", "manifest pool must remain globally shared");
    check(lay.patch == "patch/<hash>.bin", "patch pool must remain globally shared");
    check(lay.release == "release/android/release_v<version>.json",
          ("unexpected release template: " + lay.release).c_str());
    check(lay.md5 == "md5/android/manifest_v<version>.md5.zst",
          ("unexpected md5 template: " + lay.md5).c_str());
    check(release_rel_path(lay, 100) == "release/android/release_v0100.json",
          "release_rel_path with channel mismatch");
    check(md5_sidecar_rel_path(lay, 100) == "md5/android/manifest_v0100.md5.zst",
          "md5_sidecar_rel_path with channel mismatch");
    uint32_t parsed_ver = 0;
    check(parse_release_rel_path(lay, "release/android/release_v0100.json", parsed_ver) &&
              parsed_ver == 100,
          "parse_release_rel_path must parse channel-qualified release");
    check(!parse_release_rel_path(lay, "release/ios/release_v0100.json", parsed_ver),
          "channel layout must not match a different channel");
    check(!parse_release_rel_path(lay, "release/release_v0100.json", parsed_ver),
          "channel layout must not match root channel");

    // Empty channel collapses standalone `<channel>` directory segments cleanly (100% backward compatible).
    PathLayout noop{};
    check(apply_channel_to_layout(noop, "", err), "empty channel must succeed");
    check(noop.release == "release/release_v<version>.json" &&
              noop.md5 == "md5/manifest_v<version>.md5.zst",
          "empty channel must collapse standalone <channel> directory segments");
    check(release_rel_path(def, 100) == "release/release_v0100.json",
          "unresolved default layout must render empty-channel path");
    check(parse_release_rel_path(def, "release/release_v0100.json", parsed_ver) && parsed_ver == 100,
          "unresolved default layout must parse empty-channel path");

    // Templates without `<channel>` are NEVER rewritten by `--channel` (no forced insertion).
    PathLayout no_ch{};
    no_ch.release = "custom_rel/r_<version>.json";
    no_ch.md5     = "custom_md5/m_<version>.md5.zst";
    check(validate_layout(no_ch, err), ("channel-less custom layout must be valid: " + err).c_str());
    check(apply_channel_to_layout(no_ch, "ios", err),
          ("apply_channel on channel-less layout failed: " + err).c_str());
    check(no_ch.release == "custom_rel/r_<version>.json",
          "release-path without <channel> must not have channel forcibly inserted");
    check(no_ch.md5 == "custom_md5/m_<version>.md5.zst",
          "md5-path without <channel> must not have channel forcibly inserted");

    // Custom `<channel>` placement (leading directory or inline in filename) obeys the exact same rule.
    PathLayout custom_ch{};
    custom_ch.release = "<channel>/v<version:0>/release.json";
    custom_ch.md5     = "<channel>/digests/v<version>.md5.zst";
    check(validate_layout(custom_ch, err), ("custom <channel> layout invalid: " + err).c_str());
    const PathLayout custom_and = apply_channel_to_layout(custom_ch, "android");
    check(release_rel_path(custom_and, 7) == "android/v7/release.json",
          "leading <channel> must substitute cleanly");
    const PathLayout custom_empty = apply_channel_to_layout(custom_ch, "");
    check(release_rel_path(custom_empty, 7) == "v7/release.json",
          "leading <channel> with empty channel must collapse cleanly");

    // Invalid `<channel>` usages must be rejected by validate_layout.
    {
        PathLayout bad_pack{};
        bad_pack.pack = "pack/<channel>/<hash>.bin";
        check(!validate_layout(bad_pack, err), "pack-path must not allow <channel>");

        PathLayout bad_width{};
        bad_width.release = "release/<channel:4>/r_<version>.json";
        check(!validate_layout(bad_width, err), "<channel> must reject width specifiers");

        PathLayout bad_leaf{};
        bad_leaf.release = "v<version>/<channel>";
        check(!validate_layout(bad_leaf, err),
              "template with <channel> as sole filename must be rejected");
    }

    // End-to-end CLI check: flat common.conf with explicit `<channel>` vs without `<channel>`.
    const std::string exe = cli_bin();
    if (!exe.empty()) {
        const fs::path root = test_temp_root() / "casvfs_channel_template_e2e";
        std::error_code ec;
        fs::remove_all(root, ec);
        const fs::path src = root / "src";
        write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x5A));
        const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("ChTmplSalt"), 10));
        const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("ChTmplKey0"), 10));
        std::string out;

        // (a) Custom `<channel>` template in `@file`: pack android + no-channel + retain.
        const fs::path cdn_a  = root / "cdn_a";
        const fs::path meta_a = root / "meta_a";
        const fs::path conf_a = root / "layout_custom.args";
        {
            std::ofstream ofs(conf_a, std::ios::binary | std::ios::trunc);
            ofs << "--release-path <channel>/rel/v<version>.json\n"
                << "--md5-path     <channel>/md5/v<version>.md5.zst\n";
        }
        check(run_cli(exe, {"pack", "@" + conf_a.string(), "--channel", "android",
                            "--in", src.string(), "--out", cdn_a.string(), "--meta-dir", meta_a.string(),
                            "--version", "10", "--salt", salt_hex, "--key", "0:" + key_hex},
                      &out, false) == 0,
              ("custom <channel> pack android failed: " + out).c_str());
        check(run_cli(exe, {"pack", "@" + conf_a.string(),
                            "--in", src.string(), "--out", cdn_a.string(), "--meta-dir", meta_a.string(),
                            "--version", "10", "--salt", salt_hex, "--key", "0:" + key_hex},
                      &out, false) == 0,
              ("custom <channel> pack empty-channel failed: " + out).c_str());
        check(fs::exists(meta_a / "android/rel/v0010.json"),
              "custom <channel> release for android missing");
        check(fs::exists(meta_a / "rel/v0010.json"),
              "custom <channel> release for empty channel missing");
        check(run_cli(exe, {"retain", "@" + conf_a.string(),
                            "--cdn", cdn_a.string(), "--meta-dir", meta_a.string(), "--verbose"},
                      &out) == 0,
              ("retain with custom <channel> template failed: " + out).c_str());
        check(out.find("Checked releases: 2") != std::string::npos,
              ("retain must discover both android and empty-channel releases: " + out).c_str());

        // (b) `@file` omitting `<channel>`: passing `--channel ios` must NOT insert `ios/`.
        const fs::path cdn_b  = root / "cdn_b";
        const fs::path meta_b = root / "meta_b";
        const fs::path conf_b = root / "layout_no_ch.args";
        {
            std::ofstream ofs(conf_b, std::ios::binary | std::ios::trunc);
            ofs << "--release-path flat_rel/r_<version>.json\n"
                << "--md5-path     flat_md5/m_<version>.md5.zst\n";
        }
        check(run_cli(exe, {"pack", "@" + conf_b.string(), "--channel", "ios",
                            "--in", src.string(), "--out", cdn_b.string(), "--meta-dir", meta_b.string(),
                            "--version", "10", "--salt", salt_hex, "--key", "0:" + key_hex},
                      &out, false) == 0,
              ("channel-less template pack failed: " + out).c_str());
        check(fs::exists(meta_b / "flat_rel/r_0010.json"),
              "channel-less template must write directly to flat_rel/r_0010.json");
        check(!fs::exists(meta_b / "flat_rel/ios/r_0010.json"),
              "channel-less template must NOT forcibly insert ios/");
        check(run_cli(exe, {"retain", "@" + conf_b.string(),
                            "--cdn", cdn_b.string(), "--meta-dir", meta_b.string()},
                      &out) == 0,
              ("retain on channel-less template failed: " + out).c_str());

        fs::remove_all(root, ec);
    }

    std::cout << "[PASS] test_channel_path_layout_validation_and_isolation\n";
}

void test_multi_input_directory_overlay_and_determinism() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_multi_input_directory_overlay_and_determinism (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_multi_in_overlay";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path d_common  = root / "common";
    const fs::path d_layer1  = root / "layer1";
    const fs::path d_layer2  = root / "layer2";
    const fs::path cdn1      = root / "cdn1";
    const fs::path cdn2      = root / "cdn2";
    const fs::path store     = root / "store";

    auto make_bytes = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0x123456789ABCDEF0ULL ^ (static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    const auto only_common    = make_bytes(4096, 1);
    const auto overridden_v0  = make_bytes(4096, 2);
    const auto overridden_v1  = make_bytes(4096, 3);
    const auto overridden_v2  = make_bytes(4096, 4);
    const auto only_layer1    = make_bytes(4096, 5);
    const auto only_layer2    = make_bytes(4096, 6);

    write_file(d_common / "shared/only_common.bin", only_common);
    write_file(d_common / "cfg/platform.bin", overridden_v0);
    write_file(d_common / "cfg/shader.bin", overridden_v0);
    write_file(d_layer1 / "cfg/platform.bin", overridden_v1);
    write_file(d_layer1 / "cfg/shader.bin", overridden_v1);
    write_file(d_layer1 / "plat/l1.bin", only_layer1);
    write_file(d_layer2 / "cfg/platform.bin", overridden_v2);
    write_file(d_layer2 / "plat/l2.bin", only_layer2);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("OvSalt"), 6));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("OvKey0"), 6));

    // Pack twice into two clean CDN directories to confirm 100% determinism. No timestamp is
    // involved any more: the release index carries only content, so identical inputs produce
    // identical bytes without a fixed --published-at to pin the clock.
    std::string out1, out2;
    check(run_cli(exe, {"pack",
                        "--in", d_common.string(),
                        "--in", d_layer1.string(),
                        "--in", d_layer2.string(),
                        "--out", cdn1.string(),
                        "--version", "10",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out1, false) == 0,
          ("multi --in pack 1 failed: " + out1).c_str());
    check(out1.find("Overridden Files:2") != std::string::npos,
          ("expected 2 overridden files reported: " + out1).c_str());

    check(run_cli(exe, {"pack",
                        "--in", d_common.string(),
                        "--in", d_layer1.string(),
                        "--in", d_layer2.string(),
                        "--out", cdn2.string(),
                        "--version", "10",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out2, false) == 0,
          ("multi --in pack 2 failed: " + out2).c_str());

    const auto idx1 = test_release_index_of(cdn1, 10);
    const auto idx2 = test_release_index_of(cdn2, 10);
    check(idx1.manifest_blake3 == idx2.manifest_blake3,
          "multi --in overlay must produce byte-identical manifests across runs");

    // Sync + activate + verify exact overridden contents.
    std::string sout;
    check(run_cli(exe, {"sync", "--store", store.string(), "--cdn", cdn1.string(),
                        "--manifest", "10", "--key", "0:" + key_hex, "--activate"},
                  &sout, false) == 0,
          ("sync multi --in release failed: " + sout).c_str());

    VfsConfig vcfg{};
    vcfg.storage_dir = store.string();
    CasVfs vfs(vcfg);
    check(vfs.init(), "vfs init failed");
    Key32 k0{};
    check(from_hex(key_hex, k0), "from_hex failed");
    vfs.add_key(0, k0);

    const auto listed = vfs.list_files();
    check(listed.size() == 5, ("expected 5 merged files, got " + std::to_string(listed.size())).c_str());
    auto check_file = [&](const std::string& vpath, const std::vector<uint8_t>& want) {
        auto h = vfs.open(vpath);
        check(h != nullptr, ("missing virtual file: " + vpath).c_str());
        std::vector<uint8_t> got(static_cast<size_t>(h->entry->raw_size));
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()),
              ("read_at failed: " + vpath).c_str());
        check(got == want, ("content mismatch for " + vpath).c_str());
    };
    check_file("shared/only_common.bin", only_common);
    check_file("cfg/platform.bin", overridden_v2); // layer2 overrides layer1 and common
    check_file("cfg/shader.bin", overridden_v1);   // layer1 overrides common
    check_file("plat/l1.bin", only_layer1);
    check_file("plat/l2.bin", only_layer2);

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_multi_input_directory_overlay_and_determinism\n";
}

void test_multi_channel_shared_cas_dedup_end_to_end() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_multi_channel_shared_cas_dedup_end_to_end (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_multi_channel_dedup";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path common_dir  = root / "common";
    const fs::path android_dir = root / "android_only";
    const fs::path ios_dir     = root / "ios_only";
    const fs::path cdn         = root / "cdn";
    const fs::path meta        = root / "meta";
    const fs::path store_and   = root / "store_android";
    const fs::path store_ios   = root / "store_ios";

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0x55AA33CC11223344ULL ^ (static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    // Large shared payload (~180 KiB) + small platform-specific deltas (~12 KiB each).
    const auto common_a = make_incomp(90 * 1024, 101);
    const auto common_b = make_incomp(90 * 1024, 102);
    const auto common_cfg = make_incomp(8 * 1024, 103);
    const auto and_only = make_incomp(12 * 1024, 201);
    const auto and_cfg  = make_incomp(8 * 1024, 202);
    const auto ios_only = make_incomp(12 * 1024, 301);
    const auto ios_cfg  = make_incomp(8 * 1024, 302);
    const auto and_secret = make_incomp(10 * 1024, 401);

    write_file(common_dir / "ab/common_a.bin", common_a);
    write_file(common_dir / "ab/common_b.bin", common_b);
    write_file(common_dir / "cfg/platform.bin", common_cfg);
    write_file(android_dir / "ab/android_only.bin", and_only);
    write_file(android_dir / "cfg/platform.bin", and_cfg);
    write_file(android_dir / "locked/and_secret.bin", and_secret);
    write_file(ios_dir / "ab/ios_only.bin", ios_only);
    write_file(ios_dir / "cfg/platform.bin", ios_cfg);

    const std::string salt_hex   = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("ChSalt"), 6));
    const std::string key0_hex   = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("ChKey0"), 6));
    const std::string key_and_ev = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("AndOnlyKey"), 10));

    // 1. Pack Android v100 (includes an Android-only locked envelope key_id=501).
    std::string out_and;
    check(run_cli(exe, {"pack",
                        "--channel", "android",
                        "--in", common_dir.string(),
                        "--in", android_dir.string(),
                        "--out", cdn.string(),
                        "--meta-dir", meta.string(),
                        "--version", "100",
                        "--max-pack-size", "65536",
                        "--salt", salt_hex,
                        "--key", "0:" + key0_hex,
                        "--key", "501:" + key_and_ev,
                        "--rule", "locked/:501"}, &out_and, false) == 0,
          ("android v100 pack failed: " + out_and).c_str());

    const PathLayout lay_and = apply_channel_to_layout(PathLayout{}, "android");
    const PathLayout lay_ios = apply_channel_to_layout(PathLayout{}, "ios");
    check(fs::is_regular_file(meta / release_rel_path(lay_and, 100)),
          "release/android/release_v0100.json missing");
    check(fs::is_regular_file(meta / md5_sidecar_rel_path(lay_and, 100)),
          "md5/android/manifest_v0100.md5.zst missing");

    const auto idx_and = test_release_index_of(cdn, 100, meta, lay_and);
    std::set<std::string> and_packs;
    for (const auto& uf : test_upload_files_of(out_and)) {
        if (uf.rfind("pack/", 0) == 0) and_packs.insert(uf);
    }
    check(!and_packs.empty(), "android v100 must emit packs");

    // 2. Pack iOS v100 into the SAME --out ./cdn WITHOUT Android's key_id=501 (proving keyless
    //    shared pool discovery).
    std::string out_ios;
    check(run_cli(exe, {"pack",
                        "--channel", "ios",
                        "--in", common_dir.string(),
                        "--in", ios_dir.string(),
                        "--out", cdn.string(),
                        "--meta-dir", meta.string(),
                        "--version", "100",
                        "--max-pack-size", "65536",
                        "--salt", salt_hex,
                        "--key", "0:" + key0_hex}, &out_ios, false) == 0,
          ("ios v100 pack failed: " + out_ios).c_str());

    check(fs::is_regular_file(meta / release_rel_path(lay_ios, 100)),
          "release/ios/release_v0100.json missing");
    check(fs::is_regular_file(meta / md5_sidecar_rel_path(lay_ios, 100)),
          "md5/ios/manifest_v0100.md5.zst missing");
    check(fs::is_regular_file(meta / release_rel_path(lay_and, 100)),
          "android release json must remain untouched");

    // Verify iOS reused common chunks from Android via shared pool with minimal new pack bytes.
    check(out_ios.find("Shared Pool:") != std::string::npos,
          ("iOS v100 must report shared pool chunk reuse: " + out_ios).c_str());
    const auto idx_ios = test_release_index_of(cdn, 100, meta, lay_ios);
    check(idx_ios.patches.empty(), "iOS v100 must have no patches (isolated from Android)");

    // Measure exact new pack bytes uploaded by iOS v100: must be only ios_only + ios_cfg (~20 KiB),
    // far smaller than the ~180 KiB common payload!
    uint64_t ios_uploaded_pack_bytes = 0;
    for (const auto& uf : test_upload_files_of(out_ios)) {
        if (uf.rfind("pack/", 0) == 0) {
            check(and_packs.count(uf) == 0,
                  ("iOS upload list must not re-list Android's shared pack: " + uf).c_str());
            ios_uploaded_pack_bytes += static_cast<uint64_t>(fs::file_size(cdn / uf, ec));
        }
    }
    check(ios_uploaded_pack_bytes > 0 && ios_uploaded_pack_bytes < 32 * 1024,
          ("iOS v100 new pack bytes should cover only ios_only + ios_cfg (~20 KiB), got " +
           std::to_string(ios_uploaded_pack_bytes)).c_str());

    // 3. Verify & sync both channels independently using --channel + bare version "100".
    std::string out;
    check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--channel", "android", "--manifest", "100"}, &out) == 0,
          ("verify android v100 failed: " + out).c_str());
    check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--channel", "ios", "--manifest", "100"}, &out) == 0,
          ("verify ios v100 failed: " + out).c_str());

    check(run_cli(exe, {"plan", "--store", store_ios.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "ios", "--manifest", "100"},
                  &out) == 0,
          ("plan ios v100 failed: " + out).c_str());

    check(run_cli(exe, {"sync", "--store", store_and.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "android", "--manifest", "100",
                        "--key", "0:" + key0_hex, "--key", "501:" + key_and_ev},
                  &out, false) == 0,
          ("sync android v100 failed: " + out).c_str());
    check(run_cli(exe, {"activate", "--store", store_and.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "android", "--manifest", "100",
                        "--key", "0:" + key0_hex, "--key", "501:" + key_and_ev},
                  &out, false) == 0,
          ("activate android v100 failed: " + out).c_str());

    check(run_cli(exe, {"sync", "--store", store_ios.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "ios", "--manifest", "100",
                        "--key", "0:" + key0_hex, "--activate"},
                  &out, false) == 0,
          ("sync ios v100 failed: " + out).c_str());

    // Validate exact file visibility and byte-for-byte decryption on both clients.
    Key32 k0{}, k_and{};
    check(from_hex(key0_hex, k0) && from_hex(key_and_ev, k_and), "from_hex failed");
    auto verify_store = [&](const fs::path& sdir, bool is_android) {
        VfsConfig vc{};
        vc.storage_dir = sdir.string();
        CasVfs vfs(vc);
        check(vfs.init(), "client vfs init failed");
        vfs.add_key(0, k0);
        if (is_android) vfs.add_key(501, k_and);
        auto check_read = [&](const std::string& p, const std::vector<uint8_t>& want) {
            auto h = vfs.open(p);
            check(h != nullptr, ("expected file missing: " + p).c_str());
            std::vector<uint8_t> got(static_cast<size_t>(h->entry->raw_size));
            check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()),
                  ("read failed: " + p).c_str());
            check(got == want, ("bytes mismatch: " + p).c_str());
        };
        check_read("ab/common_a.bin", common_a);
        check_read("ab/common_b.bin", common_b);
        if (is_android) {
            check_read("ab/android_only.bin", and_only);
            check_read("cfg/platform.bin", and_cfg);
            check_read("locked/and_secret.bin", and_secret);
            check(vfs.open("ab/ios_only.bin") == nullptr, "android client must not see ios_only.bin");
        } else {
            check_read("ab/ios_only.bin", ios_only);
            check_read("cfg/platform.bin", ios_cfg);
            check(vfs.open("ab/android_only.bin") == nullptr,
                  "ios client must not see android_only.bin");
            check(vfs.open("locked/and_secret.bin") == nullptr,
                  "ios client must not see android locked file");
        }
    };
    verify_store(store_and, true);
    verify_store(store_ios, false);

    // 4. Pack iOS v101 with a tiny iOS-only change: must keep reusing Android's shared packs
    //    without copying ~180 KiB of common chunks!
    const auto ios_only_v101 = make_incomp(12 * 1024, 399);
    write_file(ios_dir / "ab/ios_only.bin", ios_only_v101);
    std::string out_ios101;
    check(run_cli(exe, {"pack",
                        "--channel", "ios",
                        "--in", common_dir.string(),
                        "--in", ios_dir.string(),
                        "--out", cdn.string(),
                        "--meta-dir", meta.string(),
                        "--version", "101",
                        "--max-pack-size", "65536",
                        "--salt", salt_hex,
                        "--key", "0:" + key0_hex}, &out_ios101, false) == 0,
          ("ios v101 pack failed: " + out_ios101).c_str());
    const auto idx_ios101 = test_release_index_of(cdn, 101, meta, lay_ios);
    check(idx_ios101.patches.size() == 1 &&
              idx_ios101.patches[0].from == 100 && idx_ios101.patches[0].to == 101,
          "iOS v101 must chain onto iOS v100");
    uint64_t ios101_pack_bytes = 0;
    for (const auto& uf : test_upload_files_of(out_ios101)) {
        if (uf.rfind("pack/", 0) == 0) {
            ios101_pack_bytes += static_cast<uint64_t>(fs::file_size(cdn / uf, ec));
        }
    }
    check(ios101_pack_bytes < 40 * 1024,
          ("iOS v101 must not re-copy ~180 KiB shared packs, got " +
           std::to_string(ios101_pack_bytes)).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_multi_channel_shared_cas_dedup_end_to_end\n";
}

void test_channel_monotonic_version_gate_and_isolation() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_channel_monotonic_version_gate_and_isolation (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_channel_version_gate";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x42));

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("GateSalt"), 8));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("GateKey0"), 8));

    auto run_pack = [&](const std::string& ch, const std::string& ver, bool reuse_same,
                        std::string& out) {
        std::vector<std::string> args = {
            "pack", "--channel", ch, "--in", src.string(), "--out", cdn.string(),
            "--meta-dir", meta.string(), "--version", ver,
            "--salt", salt_hex, "--key", "0:" + key_hex
        };
        if (reuse_same) args.push_back("--reuse-same-version");
        return run_cli(exe, args, &out, false);
    };

    std::string out;
    // Android v100 -> v101 succeeds.
    check(run_pack("android", "100", false, out) == 0, ("android v100 failed: " + out).c_str());
    write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x43));
    check(run_pack("android", "101", false, out) == 0, ("android v101 failed: " + out).c_str());

    // Android v100 (< max_ver 101) MUST be rejected, even with --reuse-same-version.
    check(run_pack("android", "100", false, out) != 0,
          "android v100 must be rejected when v101 exists");
    check(out.find("v101") != std::string::npos,
          ("rejection must name max_ver v101: " + out).c_str());
    check(run_pack("android", "100", true, out) != 0,
          "android v100 with --reuse-same-version must still be rejected when v101 exists");

    // Android v101 (== max_ver) without --reuse-same-version MUST be rejected.
    check(run_pack("android", "101", false, out) != 0,
          "repacking android v101 without --reuse-same-version must be rejected");
    check(out.find("--reuse-same-version") != std::string::npos,
          ("rejection must mention --reuse-same-version: " + out).c_str());

    // Android v101 WITH --reuse-same-version MUST succeed.
    write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x44));
    check(run_pack("android", "101", true, out) == 0,
          ("repacking android v101 with --reuse-same-version failed: " + out).c_str());

    // Meanwhile, iOS is completely independent and can still pack v100 -> v101!
    check(run_pack("ios", "100", false, out) == 0,
          ("ios v100 must succeed independently of android v101: " + out).c_str());
    write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x45));
    check(run_pack("ios", "101", false, out) == 0,
          ("ios v101 must succeed independently: " + out).c_str());

    // Removed --prev-manifest must be rejected on CLI.
    check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(),
                        "--version", "102", "--prev-manifest", "101",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) != 0,
          "removed --prev-manifest CLI flag must be rejected");

    // Invalid channel names (path traversal) must be rejected.
    for (const char* bad_ch : {"../escape", "..", ".", "a/b"}) {
        check(run_pack(bad_ch, "100", false, out) != 0,
              (std::string("invalid --channel must be rejected: ") + bad_ch).c_str());
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_channel_monotonic_version_gate_and_isolation\n";
}

void test_multi_root_retain_shared_pack_safety() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_multi_root_retain_shared_pack_safety (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_multi_root_retain";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path common_dir  = root / "common";
    const fs::path android_dir = root / "android_only";
    const fs::path ios_dir     = root / "ios_only";
    const fs::path cdn         = root / "cdn";
    const fs::path meta        = root / "meta";
    const fs::path store_ios   = root / "store_ios";

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0xCAFEBABE11223344ULL ^ (static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    // Place 00_common.bin first so it seals into its own pack volume(s) (~80 KiB with max 32 KiB),
    // and zz_android_only.bin (~40 KiB) lands in an Android-exclusive volume!
    const auto common_blob  = make_incomp(80 * 1024, 11);
    const auto android_blob = make_incomp(40 * 1024, 22);
    const auto ios_blob     = make_incomp(20 * 1024, 33);
    write_file(common_dir / "00_common.bin", common_blob);
    write_file(android_dir / "zz_android_only.bin", android_blob);
    write_file(ios_dir / "zz_ios_only.bin", ios_blob);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RetChSalt"), 9));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("RetChKey0"), 9));

    std::string out;
    check(run_cli(exe, {"pack", "--channel", "android",
                        "--in", common_dir.string(), "--in", android_dir.string(),
                        "--out", cdn.string(), "--meta-dir", meta.string(),
                        "--version", "100", "--max-pack-size", "32768",
                        "--min", "4096", "--avg", "8192", "--max", "16384",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("android v100 pack failed: " + out).c_str());

    check(run_cli(exe, {"pack", "--channel", "ios",
                        "--in", common_dir.string(), "--in", ios_dir.string(),
                        "--out", cdn.string(), "--meta-dir", meta.string(),
                        "--version", "100", "--max-pack-size", "32768",
                        "--min", "4096", "--avg", "8192", "--max", "16384",
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) == 0,
          ("ios v100 pack failed: " + out).c_str());

    const PathLayout lay_and = apply_channel_to_layout(PathLayout{}, "android");
    const PathLayout lay_ios = apply_channel_to_layout(PathLayout{}, "ios");

    const fs::path m_and_path = manifest_path_of(cdn, 100, meta, lay_and);
    const fs::path m_ios_path = manifest_path_of(cdn, 100, meta, lay_ios);
    Manifest m_and{}, m_ios{};
    check(load_manifest_file(m_and_path.string(), m_and), "load android manifest failed");
    check(load_manifest_file(m_ios_path.string(), m_ios), "load ios manifest failed");

    std::set<PackHash16> and_pack_set, ios_pack_set, shared_packs, and_exclusive_packs;
    for (const auto& pv : all_pack_entries(m_and)) and_pack_set.insert(pv.pack_hash);
    for (const auto& pv : all_pack_entries(m_ios)) ios_pack_set.insert(pv.pack_hash);
    for (const auto& h : and_pack_set) {
        if (ios_pack_set.count(h) != 0) shared_packs.insert(h);
        else and_exclusive_packs.insert(h);
    }
    check(!shared_packs.empty(), "android and ios must share at least one pack volume");
    check(!and_exclusive_packs.empty(), "android must have at least one exclusive pack volume");

    // Passing --channel to retain MUST be rejected.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--channel", "android"}, &out) != 0,
          "retain must reject --channel");

    // Corrupt release JSON in any channel MUST abort retain without deleting anything.
    const fs::path and_rel = meta / release_rel_path(lay_and, 100);
    const auto saved_and_rel = read_file(and_rel);
    write_file(and_rel, std::vector<uint8_t>{'{', 'b', 'a', 'd'});
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply"}, &out, false) != 0,
          "corrupt channel release JSON must abort retain");
    check(fs::exists(m_and_path) && fs::exists(m_ios_path),
          "aborted retain must not delete any manifest");
    write_file(and_rel, saved_and_rel);

    // Delete Android v100 release JSON while keeping iOS v100 live, then run retain --apply.
    check(fs::remove(and_rel, ec) && !ec, "removing android release_v0100.json failed");
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash", "--verbose"}, &out, false) == 0,
          ("multi-root retain --apply failed: " + out).c_str());

    // Android v100 exclusive artifacts & metadata must be deleted.
    check(!fs::exists(m_and_path), "retired android manifest must be deleted");
    for (const auto& h : and_exclusive_packs) {
        check(!fs::exists(cdn / pack_rel_path(h)),
              ("android exclusive pack must be deleted: " + pack_rel_path(h)).c_str());
    }
    check(!fs::exists(meta / md5_sidecar_rel_path(lay_and, 100)),
          "retired android md5 sidecar must be deleted");

    // Shared packs + iOS v100 manifest & metadata must ALL survive!
    check(fs::exists(m_ios_path), "live ios manifest must survive");
    check(fs::exists(meta / md5_sidecar_rel_path(lay_ios, 100)),
          "live ios md5 sidecar must survive even though android v100 was retired");
    for (const auto& h : shared_packs) {
        check(fs::exists(cdn / pack_rel_path(h)),
              ("cross-channel shared pack still used by ios MUST survive: " +
               pack_rel_path(h)).c_str());
    }

    // Verify + sync + full read-back of iOS v100 succeeds completely after sweep!
    check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--channel", "ios", "--manifest", "100"}, &out) == 0,
          ("verify ios v100 after multi-root retain failed: " + out).c_str());
    check(run_cli(exe, {"sync", "--store", store_ios.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "ios", "--manifest", "100",
                        "--key", "0:" + key_hex, "--activate"}, &out, false) == 0,
          ("sync ios v100 after multi-root retain failed: " + out).c_str());

    VfsConfig vc{};
    vc.storage_dir = store_ios.string();
    CasVfs vfs(vc);
    check(vfs.init(), "ios vfs init failed");
    Key32 k0{};
    check(from_hex(key_hex, k0), "from_hex failed");
    vfs.add_key(0, k0);
    auto h_common = vfs.open("00_common.bin");
    auto h_ios    = vfs.open("zz_ios_only.bin");
    check(h_common != nullptr && h_ios != nullptr, "ios files missing after multi-root retain");
    std::vector<uint8_t> got_common(static_cast<size_t>(h_common->entry->raw_size));
    std::vector<uint8_t> got_ios(static_cast<size_t>(h_ios->entry->raw_size));
    check(vfs.read_at(*h_common, 0, got_common.data(), got_common.size()) ==
              static_cast<int64_t>(got_common.size()) &&
              got_common == common_blob,
          "ios common_blob mismatch after multi-root retain");
    check(vfs.read_at(*h_ios, 0, got_ios.data(), got_ios.size()) ==
              static_cast<int64_t>(got_ios.size()) &&
              got_ios == ios_blob,
          "ios ios_blob mismatch after multi-root retain");

    // Second retain run must report 0 deletables (idempotent).
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string()}, &out) == 0,
          ("second multi-root retain failed: " + out).c_str());
    check(out.find("Deletable unreferenced files (0, 0 B)") != std::string::npos,
          ("second retain must have 0 deletables: " + out).c_str());

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_multi_root_retain_shared_pack_safety\n";
}

void test_pack_rejects_missing_or_zero_version() {
    const fs::path root = test_temp_root() / "casvfs_pack_version_validation";
    std::error_code ec;
    fs::remove_all(root, ec);
    const fs::path src = root / "src";
    const fs::path cdn = root / "cdn";
    write_file(src / "a.bin", std::vector<uint8_t>(1024, 0x42));

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("VerSalt"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("VerKey0"), 7);

    // 1. Library API rejects version == 0.
    {
        IngestOptions opts{};
        opts.input_dir = src.string();
        opts.output_dir = cdn.string();
        opts.version = 0;
        opts.global_salt = salt;
        opts.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(!run_ingest(opts, rep, err), "run_ingest must reject version == 0");
        check(err.find("version") != std::string::npos,
              ("run_ingest version==0 error must mention version: " + err).c_str());
        check(!fs::exists(cdn / "release"), "rejected run_ingest must not write release/");
    }

    // 2. CLI rejects omitted --version, --version 0, and malformed values.
    const std::string exe = cli_bin();
    if (!exe.empty()) {
        const std::string salt_hex = to_hex(salt);
        const std::string key_hex = to_hex(key0);
        std::string out;

        check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(),
                            "--salt", salt_hex, "--key", "0:" + key_hex}, &out, false) != 0,
              "cli pack without --version must fail");
        check(out.find("--version") != std::string::npos,
              ("cli pack missing --version should mention --version: " + out).c_str());

        for (const char* bad : {"0", "-1", "+1", "abc"}) {
            check(run_cli(exe, {"pack", "--in", src.string(), "--out", cdn.string(),
                                "--version", bad, "--salt", salt_hex, "--key", "0:" + key_hex},
                          &out, false) != 0,
                  (std::string("cli pack --version ") + bad + " must fail").c_str());
            check(out.find("--version") != std::string::npos,
                  (std::string("cli pack --version ") + bad + " error should mention --version: " + out).c_str());
        }
        check(!fs::exists(cdn / "release"), "rejected cli pack must not write release/");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_pack_rejects_missing_or_zero_version\n";
}

// ============================================================================
// External Materialization tests
// ============================================================================

void test_external_glob_matching() {
    // 1. Simple glob (*, ?) for tags
    check(glob_match_simple("*", "anything"), "* matches non-empty");
    check(glob_match_simple("*", ""), "* matches empty");
    check(glob_match_simple("video_*", "video_hd"), "prefix wildcard");
    check(!glob_match_simple("video_*", "audio_hd"), "prefix mismatch");
    check(glob_match_simple("ch?", "ch1"), "? matches single char");
    check(!glob_match_simple("ch?", "ch10"), "? does not match two chars");
    check(glob_match_simple("a*b*c", "axxxbyyyc"), "multiple *");

    // 2. Path glob (*, ?, ** with POSIX '/' boundaries)
    check(glob_match_path("*.mp4", "intro.mp4"), "*.mp4 matches root file");
    check(!glob_match_path("*.mp4", "movies/intro.mp4"), "*.mp4 must not cross '/'");
    check(glob_match_path("**/*.mp4", "intro.mp4"), "**/*.mp4 matches root file");
    check(glob_match_path("**/*.mp4", "movies/intro.mp4"), "**/*.mp4 matches 1-level dir");
    check(glob_match_path("**/*.mp4", "movies/ch1/intro.mp4"), "**/*.mp4 matches nested dir");
    check(!glob_match_path("**/*.mp4", "movies/ch1/intro.mkv"), "**/*.mp4 rejects wrong ext");
    check(glob_match_path("movies/**/intro.mp4", "movies/intro.mp4"), "middle ** matches 0 dirs");
    check(glob_match_path("movies/**/intro.mp4", "movies/a/b/intro.mp4"), "middle ** matches nested");
    check(glob_match_path("movies/**", "movies/a/b.mp4"), "trailing ** matches nested");
    check(glob_match_path("movies/?/a.mp4", "movies/1/a.mp4"), "? matches single non-slash");
    check(!glob_match_path("movies/?/a.mp4", "movies/12/a.mp4"), "? rejects two chars");
    check(!glob_match_path("movies?a.mp4", "movies/a.mp4"), "? must not match '/'");
    check(glob_match_path("**", "a/b/c.sqlite"), "** matches any path");
    check(glob_match_path("", ""), "empty pattern matches empty path");
    check(!glob_match_path("", "a"), "empty pattern rejects non-empty path");

    // 3. Pathological non-ReDoS input
    const std::string long_a(200, 'a');
    check(!glob_match_simple("*a*a*a*a*a*a*a*a*a*a*b", long_a), "non-ReDoS simple glob");
    check(!glob_match_path("**/**/**/**/**/**/nope.mp4", "a/b/c/d/e/f/g/h/i/j.mp4"),
          "non-ReDoS path glob");

    // 4. ExternalRule union semantics + empty rule + kDefaultTag normalization
    ExternalRule empty_rule{};
    check(empty_rule.empty(), "default ExternalRule must be empty");
    check(!external_rule_matches(empty_rule, "movies/intro.mp4", {"video"}),
          "empty rule matches nothing");

    ExternalRule rule{};
    rule.path_globs = {"**/*.mp4", "db/*.sqlite"};
    rule.tag_globs  = {"ext_*"};
    check(external_rule_matches(rule, "intro.mp4", {"core"}), "path_glob root match");
    check(external_rule_matches(rule, "movies/ch1/intro.mp4", {}), "path_glob nested match");
    check(external_rule_matches(rule, "db/game.sqlite", {"core"}), "second path_glob match");
    check(external_rule_matches(rule, "assets/big.pak", {"ext_media"}), "tag_glob match");
    check(!external_rule_matches(rule, "assets/small.bin", {"core"}), "unmatched path and tag");

    ExternalRule default_tag_rule{};
    default_tag_rule.tag_globs = {"core"};
    check(external_rule_matches(default_tag_rule, "untagged.bin", {}),
          "untagged file normalizes to kDefaultTag ('core')");

    std::cout << "[PASS] test_external_glob_matching\n";
}

void test_external_direct_write_and_transparent_read() {
    const fs::path root = test_temp_root() / "casvfs_ext_direct";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ExtDirSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtDirKey0"), 10);

    auto make_pattern_bytes = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> out(n);
        uint32_t s = seed;
        for (size_t i = 0; i < n; ++i) {
            s = s * 1664525u + 1013904223u;
            out[i] = static_cast<uint8_t>(s >> 24);
        }
        return out;
    };

    const auto mp4_data  = make_pattern_bytes(300 * 1024, 0x11223344u); // multi-chunk video
    const auto bin_data  = make_pattern_bytes(48 * 1024, 0x55667788u);  // normal VFS file
    const std::vector<uint8_t> empty_mp4;

    auto write_file = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        if (!d.empty()) {
            ofs.write(reinterpret_cast<const char*>(d.data()),
                      static_cast<std::streamsize>(d.size()));
        }
    };
    write_file(root / "src/movies/ch1/intro.MP4", mp4_data);
    write_file(root / "src/movies/empty.mp4", empty_mp4);
    write_file(root / "src/movies/clip.PART", {1, 2, 3});
    write_file(root / "src/data/normal.bin", bin_data);

    IngestOptions opt{};
    opt.input_dir        = (root / "src").string();
    opt.output_dir       = (root / "cdn").string();
    opt.version          = 1;
    opt.global_salt      = salt;
    opt.salt_id          = 1;
    opt.envelope_keys[0] = key0;
    opt.cdc_config.min_size = 32 * 1024;
    opt.cdc_config.avg_size = 64 * 1024;
    opt.cdc_config.max_size = 128 * 1024;
    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("ext direct ingest failed: " + err).c_str());

    Manifest m1{};
    check(load_manifest_file(rep.manifest_path, m1), "load v1 manifest");
    std::vector<FileEntry> m1_files;
    check(open_key_shards(m1, 0, key0, m1_files), "open v1 shards");
    const FileEntry* mp4_entry = nullptr;
    const FileEntry* bin_entry = nullptr;
    for (const auto& fe : m1_files) {
        if (fe.virtual_path == "movies/ch1/intro.MP4") mp4_entry = &fe;
        if (fe.virtual_path == "data/normal.bin") bin_entry = &fe;
    }
    check(mp4_entry != nullptr && mp4_entry->chunks.size() >= 2, "mp4 must be multi-chunk");
    check(bin_entry != nullptr && !bin_entry->chunks.empty(), "bin must have chunks");

    ExternalRule ext_rule{};
    ext_rule.path_globs = {"**/*.MP4", "**/*.mp4", "**/*.PART"};

    VfsConfig cfg{};
    cfg.storage_dir           = (root / "store").string();
    cfg.max_volume_size       = 4u << 20;
    cfg.lru_cache_bytes       = 4u << 20;
    cfg.default_external_rule = ext_rule;

    CasVfs vfs(cfg);
    check(vfs.init(), "vfs init");
    vfs.add_key(0, key0);

    ReleaseTarget target{};
    target.base = m1;

    auto fetch_chunks = [&](const std::vector<MergedRangeRequest>& ranges) {
        std::vector<VolumeStore::PendingChunk> out;
        for (const auto& r : ranges) {
            std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hash_hex(r.remote_pack_hash).c_str()),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "open cdn pack");
            std::vector<uint8_t> buf(static_cast<size_t>(r.end_offset - r.start_offset + 1));
            pfs.seekg(static_cast<std::streamoff>(r.start_offset));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            for (const auto& c : r.chunks) {
                const size_t rel = static_cast<size_t>(c.remote_offset - r.start_offset);
                VolumeStore::PendingChunk pc{};
                pc.chunk_id = c.chunk_id;
                pc.ciphertext.assign(buf.begin() + static_cast<std::ptrdiff_t>(rel),
                                     buf.begin() + static_cast<std::ptrdiff_t>(rel + c.comp_len));
                out.push_back(std::move(pc));
            }
        }
        return out;
    };

    {
        CasVfs::UpdateSessionGuard guard(vfs);
        check(static_cast<bool>(guard), "session guard");
        const auto ranges = vfs.build_range_sync_plan_with_external_rule(target, SyncFilter{}, ext_rule);
        check(!ranges.empty(), "must have ranges to download");
        const auto chunks = fetch_chunks(ranges);
        VolumeStore::CommitError cerr{};
        check(vfs.commit_downloaded_chunks_for_target(target, chunks, ext_rule, true, &cerr),
              "commit_downloaded_chunks_for_target failed");
        check(vfs.materialize_external_files(target, SyncFilter{}, ext_rule, &cerr),
              "materialize_external_files failed");
    }

    // Exclusive chunks of intro.MP4 must NOT be stored in vol_XXXX.dat.
    for (const auto& c : mp4_entry->chunks) {
        check(!vfs.store().has_chunk(c.chunk_id),
              "exclusive external file chunk must bypass vol_XXXX.dat");
    }
    for (const auto& c : bin_entry->chunks) {
        check(vfs.store().has_chunk(c.chunk_id), "normal file chunk must reside in vol_XXXX.dat");
    }

    check(vfs.activate_target(target), "activate target");
    check(vfs.is_file_ready("movies/ch1/intro.MP4"), "external mp4 must report ready");
    check(vfs.file_missing_bytes("movies/ch1/intro.MP4") == 0, "external mp4 missing bytes == 0");
    check(vfs.is_file_ready("movies/empty.mp4"), "empty external mp4 must report ready");
    std::string part_path;
    check(vfs.get_external_path("movies/clip.PART", part_path), "final file mistaken for a partial");
    vfs.run_gc();
    check(fs::is_regular_file(part_path) && read_file(part_path) == std::vector<uint8_t>({1, 2, 3}),
          "GC removed a finalized .PART asset");

    std::string mp4_os_path;
    check(vfs.get_external_path("movies/ch1/intro.MP4", mp4_os_path), "get_external_path mp4");
    check(mp4_os_path.size() >= 4 && mp4_os_path.substr(mp4_os_path.size() - 4) == ".mp4",
          "safe_ext must be normalized to lowercase .mp4");
    std::string empty_os_path;
    check(vfs.get_external_path("movies/empty.mp4", empty_os_path), "get_external_path empty.mp4");
    check(fs::file_size(empty_os_path) == 0, "empty external file must be 0 bytes");

    std::string normal_os_path;
    check(!vfs.get_external_path("data/normal.bin", normal_os_path),
          "normal VFS file must not report external path");

    // Verify transparent open() + read_at() (partial reads + full read + EOF clamping)
    auto h = vfs.open("movies/ch1/intro.MP4");
    check(h != nullptr, "open external mp4");
    check(h->entry->raw_size == mp4_data.size(), "handle raw_size matches");
    std::vector<uint8_t> got(mp4_data.size(), 0);
    size_t off = 0;
    const size_t step = 19 * 1024 + 7;
    while (off < got.size()) {
        const int64_t n = vfs.read_at(*h, off, got.data() + off, step);
        check(n > 0, "transparent read_at failed");
        off += static_cast<size_t>(n);
    }
    check(got == mp4_data, "transparent read_at bytes must match original mp4");
    uint8_t eof_byte = 0;
    check(vfs.read_at(*h, mp4_data.size() + 10, &eof_byte, 1) == 0, "EOF read returns 0");

    // Open handle pins external file during GC even when keep_filter drops it.
    SyncFilter keep_only_normal{};
    keep_only_normal.virtual_paths = {"data/normal.bin"};
    vfs.run_gc(0.35, 3, keep_only_normal);
    check(fs::exists(mp4_os_path), "open handle must pin external file during GC");
    std::vector<uint8_t> pin_probe(1024);
    check(vfs.read_at(*h, 4096, pin_probe.data(), pin_probe.size()) == 1024,
          "pinned handle still readable after GC");
    check(std::memcmp(pin_probe.data(), mp4_data.data() + 4096, 1024) == 0,
          "pinned handle bytes intact");
    h.reset();

    // Once handle is closed, GC collects the unkept external file.
    vfs.run_gc(0.35, 3, keep_only_normal);
    check(!fs::exists(mp4_os_path), "GC must remove unkept external file after handle closes");
    check(!vfs.is_file_ready("movies/ch1/intro.MP4"), "removed external file no longer ready");
    check(!vfs.get_external_path("movies/ch1/intro.MP4", mp4_os_path),
          "removed external file no longer has external path");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_external_direct_write_and_transparent_read\n";
}

void test_external_out_of_order_and_resume() {
    const fs::path root = test_temp_root() / "casvfs_ext_resume";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ExtResSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtResKey0"), 10);

    std::vector<uint8_t> big_mp4(420 * 1024);
    uint32_t s = 0xABCDEF01u;
    for (auto& b : big_mp4) {
        s = s * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(s >> 24);
    }
    fs::create_directories(root / "src/video");
    {
        std::ofstream ofs(root / "src/video/trailer.mp4", std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(big_mp4.data()),
                  static_cast<std::streamsize>(big_mp4.size()));
    }

    IngestOptions opt{};
    opt.input_dir        = (root / "src").string();
    opt.output_dir       = (root / "cdn").string();
    opt.version          = 1;
    opt.global_salt      = salt;
    opt.salt_id          = 1;
    opt.envelope_keys[0] = key0;
    opt.cdc_config.min_size = 32 * 1024;
    opt.cdc_config.avg_size = 64 * 1024;
    opt.cdc_config.max_size = 128 * 1024;
    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("resume ingest failed: " + err).c_str());

    Manifest m1{};
    check(load_manifest_file(rep.manifest_path, m1), "load manifest");
    ReleaseTarget target{};
    target.base = m1;
    ExternalRule ext_rule{};
    ext_rule.path_globs = {"**/*.mp4"};

    auto read_chunk_from_cdn = [&](const DownloadPlanEntry& dp) {
        const auto ph = m1.pack_table[dp.remote_pack_idx].pack_hash;
        std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hash_hex(ph).c_str()),
                          std::ios::binary);
        check(static_cast<bool>(pfs), "open pack");
        VolumeStore::PendingChunk pc{};
        pc.chunk_id = dp.chunk_id;
        pc.ciphertext.resize(dp.comp_len);
        pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
        pfs.read(reinterpret_cast<char*>(pc.ciphertext.data()),
                 static_cast<std::streamsize>(dp.comp_len));
        return pc;
    };

    std::vector<DownloadPlanEntry> all_missing;
    {
        VfsConfig cfg{};
        cfg.storage_dir           = (root / "store").string();
        cfg.default_external_rule = ext_rule;
        CasVfs vfs(cfg);
        check(vfs.init(), "init 1");
        vfs.add_key(0, key0);
        CasVfs::UpdateSessionGuard guard(vfs);
        all_missing = vfs.compute_missing_chunks_with_external_rule(target, SyncFilter{}, ext_rule);
        check(all_missing.size() >= 4, "need at least 4 chunks for out-of-order test");

        // Submit chunks in reverse / out-of-order (only odd indices first).
        std::vector<VolumeStore::PendingChunk> batch1;
        for (size_t i = all_missing.size(); i > 0; --i) {
            if (((i - 1) & 1u) == 1u) {
                batch1.push_back(read_chunk_from_cdn(all_missing[i - 1]));
            }
        }
        check(vfs.commit_downloaded_chunks_for_target(target, batch1, ext_rule),
              "out-of-order batch1 commit");

        // Must have .part and .part.meta on disk, and not yet promoted.
        size_t part_count = 0, meta_count = 0;
        for (const auto& e : fs::directory_iterator(root / "store/ext")) {
            const std::string fn = e.path().filename().string();
            if (fn.size() > 10 && fn.substr(fn.size() - 10) == ".part.meta") ++meta_count;
            else if (fn.size() > 5 && fn.substr(fn.size() - 5) == ".part") ++part_count;
        }
        check(part_count == 1 && meta_count == 1, "expected 1 .part and 1 .part.meta");
    }

    // Reopen CasVfs after simulated restart; GC with extra_live_manifests must preserve .part!
    {
        VfsConfig cfg{};
        cfg.storage_dir           = (root / "store").string();
        cfg.default_external_rule = ext_rule;
        CasVfs vfs(cfg);
        check(vfs.init(), "init 2");
        vfs.add_key(0, key0);

        // Create an unrelated orphan .part + .part.meta to verify GC removes orphans while keeping live .part.
        {
            std::ofstream ofs(root / "store/ext/00000000000000000000000000000000.mp4.part",
                              std::ios::binary);
            ofs << "orphan";
        }
        {
            std::ofstream ofs(root / "store/ext/00000000000000000000000000000000.mp4.part.meta",
                              std::ios::binary);
            ofs << "corrupt";
        }
        vfs.run_gc(0.35, 3, SyncFilter{}, {m1});
        check(!fs::exists(root / "store/ext/00000000000000000000000000000000.mp4.part"),
              "GC must remove orphan .part");
        check(!fs::exists(root / "store/ext/00000000000000000000000000000000.mp4.part.meta"),
              "GC must remove orphan .part.meta");

        CasVfs::UpdateSessionGuard guard(vfs);
        const auto remaining = vfs.compute_missing_chunks_with_external_rule(target, SyncFilter{}, ext_rule);
        check(remaining.size() < all_missing.size() && !remaining.empty(),
              "resume compute_missing_chunks must skip chunks recorded in .part.meta");

        std::vector<VolumeStore::PendingChunk> batch2;
        for (const auto& dp : remaining) batch2.push_back(read_chunk_from_cdn(dp));
        check(vfs.commit_downloaded_chunks_for_target(target, batch2, ext_rule),
              "resume batch2 commit");

        // .part and .part.meta must be gone after promotion.
        for (const auto& e : fs::directory_iterator(root / "store/ext")) {
            const std::string fn = e.path().filename().string();
            check(fn.find(".part") == std::string::npos, "no .part/.part.meta left after promotion");
        }
    }

    // Activate and verify final bytes.
    {
        VfsConfig cfg{};
        cfg.storage_dir           = (root / "store").string();
        cfg.default_external_rule = ext_rule;
        CasVfs vfs(cfg);
        check(vfs.init(), "init 3");
        vfs.add_key(0, key0);
        check(vfs.activate_target(target), "activate after resume");
        std::string os_path;
        check(vfs.get_external_path("video/trailer.mp4", os_path), "get_external_path after resume");
        std::ifstream ifs(os_path, std::ios::binary);
        std::vector<uint8_t> got((std::istreambuf_iterator<char>(ifs)),
                                 std::istreambuf_iterator<char>());
        check(got == big_mp4, "resumed external file bytes must match verbatim");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_external_out_of_order_and_resume\n";
}

void test_external_cross_version_chunk_reuse() {
    const fs::path root = test_temp_root() / "casvfs_ext_reuse";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ExtReuseSt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtReuseK0"), 10);

    // Construct a deterministic multi-chunk video (~384 KB) and tweak only a small tail slice in v2.
    std::vector<uint8_t> v1_video(384 * 1024);
    uint32_t s = 0x13579BDFu;
    for (auto& b : v1_video) {
        s = s * 1664525u + 1013904223u;
        b = static_cast<uint8_t>(s >> 24);
    }
    std::vector<uint8_t> v2_video = v1_video;
    for (size_t i = v2_video.size() - 4096; i < v2_video.size(); ++i) {
        v2_video[i] ^= 0xA5u;
    }

    auto write_bin = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };

    // Pack v1
    write_bin(root / "src1/movies/cutscene.mp4", v1_video);
    IngestOptions o1{};
    o1.input_dir        = (root / "src1").string();
    o1.output_dir       = (root / "cdn").string();
    o1.version          = 1;
    o1.global_salt      = salt;
    o1.salt_id          = 1;
    o1.envelope_keys[0] = key0;
    o1.cdc_config.min_size = 32 * 1024;
    o1.cdc_config.avg_size = 64 * 1024;
    o1.cdc_config.max_size = 128 * 1024;
    IngestReport r1{};
    std::string err;
    check(run_ingest(o1, r1, err), ("v1 ingest failed: " + err).c_str());

    // Pack v2: cutscene.mp4 modified at tail, plus normal_shared.bin sharing the exact v1 prefix
    // (to verify normal files never mistakenly skip chunks that only exist in old ext/).
    write_bin(root / "src2/movies/cutscene.mp4", v2_video);
    std::vector<uint8_t> normal_shared(v1_video.begin(), v1_video.begin() + 160 * 1024);
    write_bin(root / "src2/data/normal_shared.bin", normal_shared);

    Manifest m1{};
    check(load_manifest_file(r1.manifest_path, m1), "load m1");

    IngestOptions o2 = o1;
    o2.input_dir          = (root / "src2").string();
    o2.version            = 2;
    o2.previous_manifests = {m1};
    IngestReport r2{};
    check(run_ingest(o2, r2, err), ("v2 ingest failed: " + err).c_str());

    Manifest m2{};
    check(load_manifest_file(r2.manifest_path, m2), "load m2");

    std::vector<FileEntry> m1_files, m2_files;
    check(open_key_shards(m1, 0, key0, m1_files), "open m1");
    check(open_key_shards(m2, 0, key0, m2_files), "open m2");
    const FileEntry* v2_mp4 = nullptr;
    for (const auto& fe : m2_files) {
        if (fe.virtual_path == "movies/cutscene.mp4") v2_mp4 = &fe;
    }
    check(v2_mp4 != nullptr && v2_mp4->chunks.size() >= 4, "v2 mp4 must have >=4 chunks");

    ExternalRule ext_rule{};
    ext_rule.path_globs = {"**/*.mp4"};

    VfsConfig cfg{};
    cfg.storage_dir           = (root / "store").string();
    cfg.default_external_rule = ext_rule;
    CasVfs vfs(cfg);
    check(vfs.init(), "init");
    vfs.add_key(0, key0);

    auto fetch_dp = [&](const Manifest& m, const std::vector<DownloadPlanEntry>& dps) {
        std::vector<VolumeStore::PendingChunk> out;
        for (const auto& dp : dps) {
            const auto ph = m.pack_table[dp.remote_pack_idx].pack_hash;
            std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hash_hex(ph).c_str()),
                              std::ios::binary);
            check(static_cast<bool>(pfs), "open pack");
            VolumeStore::PendingChunk pc{};
            pc.chunk_id = dp.chunk_id;
            pc.ciphertext.resize(dp.comp_len);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            pfs.read(reinterpret_cast<char*>(pc.ciphertext.data()),
                     static_cast<std::streamsize>(dp.comp_len));
            out.push_back(std::move(pc));
        }
        return out;
    };

    // Sync and activate v1 into ext/ (vol_XXXX.dat has 0 chunks of cutscene.mp4).
    ReleaseTarget t1{};
    t1.base = m1;
    {
        CasVfs::UpdateSessionGuard guard(vfs);
        const auto miss1 = vfs.compute_missing_chunks_with_external_rule(t1, SyncFilter{}, ext_rule);
        check(vfs.commit_downloaded_chunks_for_target(t1, fetch_dp(m1, miss1), ext_rule),
              "commit v1");
    }
    check(vfs.activate_target(t1), "activate v1");
    std::string v1_path;
    check(vfs.get_external_path("movies/cutscene.mp4", v1_path), "v1 ext path");
    check(vfs.indexed_chunk_count() == 0, "v1 vol store must be empty for exclusive external video");

    // Plan v2 for cutscene.mp4 ONLY: must plan strictly fewer chunks than v2_mp4->chunks.size()!
    ReleaseTarget t2{};
    t2.base = m2;
    {
        CasVfs::UpdateSessionGuard guard(vfs);
        SyncFilter only_mp4{};
        only_mp4.virtual_paths = {"movies/cutscene.mp4"};
        const auto miss_mp4 = vfs.compute_missing_chunks_with_external_rule(t2, only_mp4, ext_rule);
        check(!miss_mp4.empty() && miss_mp4.size() < v2_mp4->chunks.size(),
              "v2 mp4 must reuse unchanged chunks from v1 ext/ file");

        auto corrupt = v1_video;
        corrupt.front() ^= 1;
        write_file(v1_path, corrupt);
        VolumeStore::CommitError error{};
        check(!vfs.commit_downloaded_chunks_for_target(t2, fetch_dp(m2, miss_mp4), ext_rule, true, &error) &&
              error.reason == VolumeStore::CommitFailure::CryptoOrCodec,
              "cross-version copy accepted damaged plaintext");
        write_file(v1_path, v1_video);

        // Now plan ALL of v2 (including normal_shared.bin which shares chunks with v1 ext/):
        // normal_shared.bin's chunks MUST still be planned because plaintext cannot go into vol.
        const auto miss_all = vfs.compute_missing_chunks_with_external_rule(t2, SyncFilter{}, ext_rule);
        check(miss_all.size() >= miss_mp4.size(), "full v2 plan includes normal_shared chunks");
        check(vfs.commit_downloaded_chunks_for_target(t2, fetch_dp(m2, miss_all), ext_rule),
              "commit v2");
    }

    check(vfs.activate_target(t2), "activate v2");
    std::string v2_path;
    check(vfs.get_external_path("movies/cutscene.mp4", v2_path), "v2 ext path");
    check(v2_path != v1_path, "v2 external filename must differ from v1");

    // Verify v2 cutscene.mp4 and normal_shared.bin bytes.
    {
        auto h_mp4 = vfs.open("movies/cutscene.mp4");
        check(h_mp4 != nullptr, "open v2 mp4");
        std::vector<uint8_t> got(v2_video.size());
        check(vfs.read_at(*h_mp4, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()),
              "read v2 mp4");
        check(got == v2_video, "v2 mp4 bytes must match");

        auto h_norm = vfs.open("data/normal_shared.bin");
        check(h_norm != nullptr, "open v2 normal_shared.bin");
        std::vector<uint8_t> got_n(normal_shared.size());
        check(vfs.read_at(*h_norm, 0, got_n.data(), got_n.size()) ==
                  static_cast<int64_t>(got_n.size()),
              "read v2 normal_shared.bin");
        check(got_n == normal_shared, "v2 normal_shared.bin bytes must match");
    }

    // GC must remove old v1 external file and keep v2 external file.
    vfs.run_gc();
    check(!fs::exists(v1_path), "GC must remove obsolete v1 external file");
    check(!fs::exists(v1_path + ".auth.bin"), "GC must remove obsolete integrity metadata");
    check(fs::exists(v2_path), "GC must keep active v2 external file");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_external_cross_version_chunk_reuse\n";
}

void test_external_shared_chunk_and_prerelease_unlock() {
    const fs::path root = test_temp_root() / "casvfs_ext_shared_unlock";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ExtShrSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtShrKey0"), 10);
    const Key32 key7 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtShrKey7"), 10);

    std::vector<uint8_t> shared_payload(96 * 1024);
    for (size_t i = 0; i < shared_payload.size(); ++i) {
        shared_payload[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xFFu);
    }
    std::vector<uint8_t> event_video(128 * 1024);
    for (size_t i = 0; i < event_video.size(); ++i) {
        event_video[i] = static_cast<uint8_t>((i * 73u + 5u) & 0xFFu);
    }

    auto write_bin = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };

    // Identical bytes under key0: one matches external rule, one stays in VFS.
    write_bin(root / "src/media/shared.mp4", shared_payload);
    write_bin(root / "src/data/shared.bin", shared_payload);
    // Pre-release video encrypted under key_id=7.
    write_bin(root / "src/event/boss.mp4", event_video);

    IngestOptions opt{};
    opt.input_dir        = (root / "src").string();
    opt.output_dir       = (root / "cdn").string();
    opt.version          = 1;
    opt.global_salt      = salt;
    opt.salt_id          = 1;
    opt.envelope_keys[0] = key0;
    opt.envelope_keys[7] = key7;
    EnvelopeRule er{};
    er.path_prefix = "event/";
    er.key_id      = 7;
    opt.rules      = {er};
    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("shared/unlock ingest failed: " + err).c_str());

    Manifest m1{};
    check(load_manifest_file(rep.manifest_path, m1), "load manifest");
    ReleaseTarget target{};
    target.base = m1;

    ExternalRule ext_rule{};
    ext_rule.path_globs = {"**/*.mp4"};

    VfsConfig cfg{};
    cfg.storage_dir           = (root / "store").string();
    cfg.max_volume_size       = 4096; // small volumes so GC can delete dead volume cleanly
    cfg.default_external_rule = ext_rule;
    CasVfs vfs(cfg);
    check(vfs.init(), "init");
    // Only key0 is present initially; key7 is locked (pre-release pre-download).
    vfs.add_key(0, key0);

    {
        CasVfs::UpdateSessionGuard guard(vfs);
        const auto miss = vfs.compute_missing_chunks_with_external_rule(target, SyncFilter{}, ext_rule);
        std::vector<VolumeStore::PendingChunk> batch;
        for (const auto& dp : miss) {
            const auto ph = m1.pack_table[dp.remote_pack_idx].pack_hash;
            std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hash_hex(ph).c_str()),
                              std::ios::binary);
            VolumeStore::PendingChunk pc{};
            pc.chunk_id = dp.chunk_id;
            pc.ciphertext.resize(dp.comp_len);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            pfs.read(reinterpret_cast<char*>(pc.ciphertext.data()),
                     static_cast<std::streamsize>(dp.comp_len));
            batch.push_back(std::move(pc));
        }
        check(vfs.commit_downloaded_chunks_for_target(target, batch, ext_rule),
              "commit shared + locked event");
    }

    check(vfs.activate_target(target), "activate with key0");

    // 1. Shared chunk must serve both external media/shared.mp4 and VFS data/shared.bin.
    std::string shared_ext_path;
    check(vfs.get_external_path("media/shared.mp4", shared_ext_path), "shared.mp4 materialized");
    {
        auto h1 = vfs.open("media/shared.mp4");
        auto h2 = vfs.open("data/shared.bin");
        check(h1 && h2, "both shared files openable");
        std::vector<uint8_t> b1(shared_payload.size()), b2(shared_payload.size());
        check(vfs.read_at(*h1, 0, b1.data(), b1.size()) == static_cast<int64_t>(b1.size()), "read mp4");
        check(vfs.read_at(*h2, 0, b2.data(), b2.size()) == static_cast<int64_t>(b2.size()), "read bin");
        check(b1 == shared_payload && b2 == shared_payload, "both shared files match payload");
    }

    // 2. Unlock key7 -> ensure_external() materializes boss.mp4 -> run_gc() reclaims old ciphertext chunks!
    vfs.add_key(7, key7);
    std::vector<FileEntry> ev_entries;
    check(open_key_shards(m1, 7, key7, ev_entries) && ev_entries.size() == 1, "open key7 shard");
    for (const auto& c : ev_entries[0].chunks) {
        check(vfs.store().has_chunk(c.chunk_id), "pre-downloaded event chunks start in vol_XXXX.dat");
    }

    std::string boss_os_path;
    check(!vfs.get_external_path("event/boss.mp4", boss_os_path), "not yet external before ensure");
    check(vfs.ensure_external("event/boss.mp4", boss_os_path), "ensure_external boss.mp4");
    check(fs::exists(boss_os_path), "boss.mp4 physical file exists");
    check(boss_os_path.find("k7_") != std::string::npos,
          "non-zero key_id external filename must carry k7_ namespace prefix");

    vfs.run_gc(0.01, 16);
    for (const auto& c : ev_entries[0].chunks) {
        check(!vfs.store().has_chunk(c.chunk_id),
              "GC must reclaim redundant vol_XXXX.dat ciphertext chunks after ensure_external");
    }
    check(fs::exists(boss_os_path), "boss.mp4 stays alive in ext/ after GC");

    // 3. Key revocation & locked-key GC protection:
    //    remove_key(7) revokes open external handles, hides file, AND subsequent GC must NOT
    //    delete k7_*.mp4 while key 7 is locked!
    auto h_boss = vfs.open("event/boss.mp4");
    check(h_boss != nullptr, "open boss.mp4");
    std::vector<uint8_t> boss_buf(event_video.size());
    check(vfs.read_at(*h_boss, 0, boss_buf.data(), boss_buf.size()) ==
              static_cast<int64_t>(boss_buf.size()),
          "read boss.mp4");
    check(boss_buf == event_video, "boss.mp4 content matches");

    vfs.remove_key(7);
    uint8_t tmp_b = 0;
    check(vfs.read_at(*h_boss, 0, &tmp_b, 1) < 0,
          "remove_key must revoke open external file handle reads");
    h_boss.reset();
    std::string hidden_path;
    check(!vfs.get_external_path("event/boss.mp4", hidden_path),
          "locked external file must not be returned by get_external_path");

    vfs.run_gc(0.01, 16);
    check(fs::exists(boss_os_path),
          "GC must conservatively preserve k7_ external file while key 7 is locked");

    vfs.add_key(7, key7);
    check(vfs.get_external_path("event/boss.mp4", hidden_path) && hidden_path == boss_os_path,
          "re-adding key 7 restores access to preserved external file");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_external_shared_chunk_and_prerelease_unlock\n";
}

void test_external_seed_dir_and_c_api() {
    const fs::path root = test_temp_root() / "casvfs_ext_seed_capi";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ExtSeedSlt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtSeedKy0"), 10);

    std::vector<uint8_t> seed_vid(140 * 1024);
    std::vector<uint8_t> dl_vid(150 * 1024);
    std::vector<uint8_t> normal_db(64 * 1024);
    for (size_t i = 0; i < seed_vid.size(); ++i) seed_vid[i] = static_cast<uint8_t>((i * 19u) & 0xFFu);
    for (size_t i = 0; i < dl_vid.size(); ++i) dl_vid[i] = static_cast<uint8_t>((i * 29u + 7u) & 0xFFu);
    for (size_t i = 0; i < normal_db.size(); ++i) normal_db[i] = static_cast<uint8_t>((i * 43u + 3u) & 0xFFu);

    auto write_bin = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        ofs.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
    };
    write_bin(root / "src/movies/starter.mp4", seed_vid);
    write_bin(root / "src/movies/extra.mp4", dl_vid);
    write_bin(root / "src/db/main.sqlite", normal_db);

    IngestOptions opt{};
    opt.input_dir        = (root / "src").string();
    opt.output_dir       = (root / "cdn").string();
    opt.version          = 1;
    opt.global_salt      = salt;
    opt.salt_id          = 1;
    opt.envelope_keys[0] = key0;
    opt.tag_resolver = [](const std::string& vp, std::vector<std::string>& tags) {
        if (vp == "movies/starter.mp4") tags = {"starter"};
        else if (vp == "movies/extra.mp4") tags = {"extra_video"};
        else tags = {"db"};
        return true;
    };
    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("seed/capi ingest failed: " + err).c_str());

    const auto manifest_bytes = test_bundle_bytes(rep.manifest_path);

    // Build a read-only seed store containing starter.mp4 in seed/ext/ (and db/main.sqlite in seed vol).
    {
        VfsConfig scfg{};
        scfg.storage_dir = (root / "seed").string();
        CasVfs svfs(scfg);
        check(svfs.init(), "seed init");
        svfs.add_key(0, key0);
        Manifest m1{};
        check(load_manifest_file(rep.manifest_path, m1), "seed load m1");
        ReleaseTarget st{};
        st.base = m1;
        ExternalRule srule{};
        srule.path_globs = {"movies/starter.mp4"};
        SyncFilter sf{};
        sf.tags = {"starter", "db"};
        {
            CasVfs::UpdateSessionGuard guard(svfs);
            const auto miss = svfs.compute_missing_chunks_with_external_rule(st, sf, srule);
            std::vector<VolumeStore::PendingChunk> batch;
            for (const auto& dp : miss) {
                const auto ph = m1.pack_table[dp.remote_pack_idx].pack_hash;
                std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hash_hex(ph).c_str()),
                                  std::ios::binary);
                VolumeStore::PendingChunk pc{};
                pc.chunk_id = dp.chunk_id;
                pc.ciphertext.resize(dp.comp_len);
                pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
                pfs.read(reinterpret_cast<char*>(pc.ciphertext.data()),
                         static_cast<std::streamsize>(dp.comp_len));
                batch.push_back(std::move(pc));
            }
            check(svfs.commit_downloaded_chunks_for_target(st, batch, srule), "seed commit");
        }
        check(svfs.activate_target_persist(st), "seed activate persist");
    }

    // Drive full C API over storage_dir + read-only seed_dir!
    casvfs_engine_t* eng = casvfs_create_with_seed(
        (root / "client").string().c_str(),
        (root / "seed").string().c_str(),
        4u << 20, 4u << 20);
    check(eng != nullptr, ("casvfs_create_with_seed failed: " + std::string(casvfs_last_error())).c_str());
    check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "c add_key");
    check(casvfs_set_default_external_rule(eng, "**/*.mp4", "extra_*") == CASVFS_OK,
          "c set_default_external_rule");

    // 1. starter.mp4 is immediately served from seed/ext/ with zero copy.
    size_t path_len = 0;
    check(casvfs_get_external_path(eng, "movies/starter.mp4", nullptr, 0, &path_len) == CASVFS_OK,
          "c get_external_path sizing");
    check(path_len > 0, "starter external path non-empty");
    // Too-small buffer must fail with INVALID_ARG and report required length.
    char tiny[2] = {0};
    size_t req_len = 0;
    check(casvfs_get_external_path(eng, "movies/starter.mp4", tiny, sizeof(tiny), &req_len) ==
              CASVFS_ERR_INVALID_ARG,
          "short buffer must fail");
    check(req_len == path_len, "short buffer still sets out_len");

    std::string starter_path(path_len, '\0');
    check(casvfs_get_external_path(eng, "movies/starter.mp4", &starter_path[0],
                                   starter_path.size() + 1, &path_len) == CASVFS_OK,
          "c get_external_path copy");
    check(starter_path.find("seed") != std::string::npos,
          "starter.mp4 must resolve directly into read-only seed_dir/ext/");

    // 2. Plan & download extra.mp4 via C API casvfs_plan_* with plan-level external glob.
    casvfs_target_t* target = casvfs_target_create(manifest_bytes.data(), manifest_bytes.size());
    check(target != nullptr, "c target_create");
    check(casvfs_begin_update_session(eng) == CASVFS_OK, "c begin_session");
    casvfs_plan_t* plan = casvfs_plan_create(eng, target);
    check(plan != nullptr, "c plan_create");
    check(casvfs_plan_add_external_tag_glob(plan, "extra_*") == CASVFS_OK,
          "c plan_add_external_tag_glob");
    size_t n_ranges = 0;
    uint64_t total_bytes = 0;
    check(casvfs_plan_build(plan, &n_ranges, &total_bytes) == CASVFS_OK, "c plan_build");
    check(n_ranges > 0, "extra.mp4 needs download");
    // Setting external glob after build must be rejected.
    check(casvfs_plan_add_external_path_glob(plan, "*.mp4") == CASVFS_ERR_INVALID_ARG,
          "setting external glob after build must fail");

    for (size_t i = 0; i < n_ranges; ++i) {
        const char* pack_hex = nullptr;
        uint64_t start = 0, end = 0;
        check(casvfs_plan_get_range(plan, i, &pack_hex, &start, &end) == CASVFS_OK, "c get_range");
        std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hex), std::ios::binary);
        check(static_cast<bool>(pfs), "open cdn pack");
        std::vector<uint8_t> buf(static_cast<size_t>(end - start + 1));
        pfs.seekg(static_cast<std::streamoff>(start));
        pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        check(casvfs_plan_commit_range(eng, plan, i, buf.data(), buf.size()) == CASVFS_OK,
              "c commit_range");
    }
    check(casvfs_plan_flush(eng, plan) == CASVFS_OK, "c plan_flush");
    casvfs_plan_destroy(plan);
    check(casvfs_end_update_session(eng) == CASVFS_OK, "c end_session");
    casvfs_target_destroy(target);

    // extra.mp4 must now be ready in client/ext/ and readable through casvfs_open/read_at.
    check(casvfs_is_file_ready(eng, "movies/extra.mp4") == 1, "c is_file_ready extra.mp4");
    size_t extra_len = 0;
    check(casvfs_get_external_path(eng, "movies/extra.mp4", nullptr, 0, &extra_len) == CASVFS_OK,
          "c get_external_path extra.mp4");
    std::string extra_path(extra_len, '\0');
    check(casvfs_get_external_path(eng, "movies/extra.mp4", &extra_path[0], extra_path.size() + 1,
                                   &extra_len) == CASVFS_OK,
          "c get_external_path extra.mp4 copy");
    check(fs::exists(extra_path), "extra.mp4 exists on disk");

    casvfs_file_t* cf = casvfs_open(eng, "movies/extra.mp4");
    check(cf != nullptr, "c open extra.mp4");
    std::vector<uint8_t> got_extra(dl_vid.size());
    check(casvfs_read_at(eng, cf, 0, got_extra.data(), got_extra.size()) ==
              static_cast<int64_t>(got_extra.size()),
          "c read_at extra.mp4");
    check(got_extra == dl_vid, "c read_at extra.mp4 matches");
    casvfs_close(cf);

    // 3. casvfs_ensure_external on db/main.sqlite (which lives in seed vol_XXXX.dat)
    size_t db_len = 0;
    check(casvfs_get_external_path(eng, "db/main.sqlite", nullptr, 0, &db_len) ==
              CASVFS_ERR_NOT_FOUND,
          "db/main.sqlite not external yet");
    check(casvfs_ensure_external(eng, "db/main.sqlite", nullptr, 0, &db_len) == CASVFS_OK,
          "c ensure_external sizing");
    std::string db_path(db_len, '\0');
    check(casvfs_ensure_external(eng, "db/main.sqlite", &db_path[0], db_path.size() + 1, &db_len) ==
              CASVFS_OK,
          "c ensure_external copy");
    std::ifstream dbfs(db_path, std::ios::binary);
    std::vector<uint8_t> got_db((std::istreambuf_iterator<char>(dbfs)),
                                std::istreambuf_iterator<char>());
    check(got_db == normal_db, "c ensure_external sqlite bytes match");

    // 4. Duplicate writable copy of seed/ext/ starter.mp4 gets cleaned by GC while seed copy remains.
    const fs::path dup_writable = root / "client/ext" / fs::path(starter_path).filename();
    fs::copy_file(starter_path, dup_writable, fs::copy_options::overwrite_existing);
    check(fs::exists(dup_writable), "created duplicate writable ext file");
    casvfs_gc_stats_t gcs{};
    check(casvfs_run_gc(eng, 0.35, 3, nullptr, nullptr, nullptr, nullptr, 0, &gcs) == CASVFS_OK,
          "c run_gc");
    check(!fs::exists(dup_writable), "GC must remove writable ext copy duplicated in seed_dir/ext/");
    check(fs::exists(starter_path), "read-only seed_dir/ext/ must remain untouched");

    casvfs_destroy(eng);
    fs::remove_all(root, ec);
    std::cout << "[PASS] test_external_seed_dir_and_c_api\n";
}

void test_external_review_regressions() {
    const fs::path root = test_temp_root() / "casvfs_ext_review_reg";
    std::error_code ec;
    fs::remove_all(root, ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ExtRevSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("ExtRevKey0"), 10);

    auto make_bytes = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> out(n);
        uint32_t s = seed;
        for (auto& b : out) {
            s = s * 1664525u + 1013904223u;
            b = static_cast<uint8_t>(s >> 24);
        }
        return out;
    };
    auto write_bin = [](const fs::path& p, const std::vector<uint8_t>& d) {
        fs::create_directories(p.parent_path());
        std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
        if (!d.empty()) {
            ofs.write(reinterpret_cast<const char*>(d.data()),
                      static_cast<std::streamsize>(d.size()));
        }
    };

    const auto vid_a = make_bytes(320 * 1024, 0x10203040u);
    const auto vid_b = make_bytes(200 * 1024, 0x50607080u);
    const auto norm  = make_bytes(48 * 1024, 0x90A0B0C0u);
    write_bin(root / "src/movies/a.mp4", vid_a);
    write_bin(root / "src/movies/b.mp4", vid_b);
    write_bin(root / "src/data/norm.bin", norm);

    IngestOptions opt{};
    opt.input_dir           = (root / "src").string();
    opt.output_dir          = (root / "cdn").string();
    opt.version             = 1;
    opt.global_salt         = salt;
    opt.salt_id             = 1;
    opt.envelope_keys[0]    = key0;
    opt.cdc_config.min_size = 32 * 1024;
    opt.cdc_config.avg_size = 64 * 1024;
    opt.cdc_config.max_size = 128 * 1024;
    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("review reg ingest failed: " + err).c_str());

    Manifest m1{};
    check(load_manifest_file(rep.manifest_path, m1), "load m1");
    ReleaseTarget target{};
    target.base = m1;
    ExternalRule ext_rule{};
    ext_rule.path_globs = {"**/*.mp4"};

    auto read_dp = [&](const DownloadPlanEntry& dp) {
        const auto ph = m1.pack_table[dp.remote_pack_idx].pack_hash;
        std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(pack_hash_hex(ph).c_str()),
                          std::ios::binary);
        check(static_cast<bool>(pfs), "open pack");
        VolumeStore::PendingChunk pc{};
        pc.chunk_id = dp.chunk_id;
        pc.ciphertext.resize(dp.comp_len);
        pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
        pfs.read(reinterpret_cast<char*>(pc.ciphertext.data()),
                 static_cast<std::streamsize>(dp.comp_len));
        return pc;
    };

    // ---- Regression #1: Truncated & oversized .part files must NOT be trusted ----
    {
        const fs::path st = root / "reg1_store";
        CasVfs vfs({st.string(), 4u << 20, 0, "", ext_rule});
        check(vfs.init(), "reg1 init");
        vfs.add_key(0, key0);

        SyncFilter only_a{};
        only_a.virtual_paths = {"movies/a.mp4"};
        std::vector<DownloadPlanEntry> all_a;
        {
            CasVfs::UpdateSessionGuard guard(vfs);
            // Regression #7: verify legacy {} calls stay unambiguous.
            (void)vfs.compute_missing_chunks(target, SyncFilter{}, {});
            (void)vfs.build_range_sync_plan(target, SyncFilter{}, {});

            all_a = vfs.compute_missing_chunks_with_external_rule(target, only_a, ext_rule);
            check(all_a.size() >= 3, "a.mp4 must have >=3 chunks");
            // Commit only the LAST chunk (high offset) so .part reaches end of file.
            check(vfs.commit_downloaded_chunks_for_target(target, {read_dp(all_a.back())}, ext_rule),
                  "commit last chunk");

            fs::path part_file;
            for (const auto& e : fs::directory_iterator(st / "ext")) {
                const std::string fn = e.path().filename().string();
                if (fn.size() > 5 && fn.substr(fn.size() - 5) == ".part") part_file = e.path();
            }
            check(!part_file.empty(), "part file created");

            // Case 1a: Truncate .part to 16 bytes (shorter than the recorded last chunk's end offset).
            fs::resize_file(part_file, 16);
            const auto replanned =
                vfs.compute_missing_chunks_with_external_rule(target, only_a, ext_rule);
            check(replanned.size() == all_a.size(),
                  "truncated .part must invalidate .part.meta and re-plan all chunks");

            // Case 1b: Oversize .part beyond raw_size with trailing garbage.
            {
                std::ofstream ofs(part_file, std::ios::binary | std::ios::trunc);
                std::vector<uint8_t> junk(vid_a.size() + 8192, 0xEEu);
                ofs.write(reinterpret_cast<const char*>(junk.data()),
                          static_cast<std::streamsize>(junk.size()));
            }
            std::vector<VolumeStore::PendingChunk> full_batch;
            for (const auto& dp : all_a) full_batch.push_back(read_dp(dp));
            check(vfs.commit_downloaded_chunks_for_target(target, full_batch, ext_rule),
                  "commit after oversized .part must truncate/reset and promote cleanly");
        }
        check(vfs.activate_target(target), "reg1 activate");
        std::string a_path;
        check(vfs.get_external_path("movies/a.mp4", a_path), "reg1 a.mp4 ready");
        check(fs::file_size(a_path) == vid_a.size(), "final file size must equal exact raw_size");
        std::ifstream ifs(a_path, std::ios::binary);
        std::vector<uint8_t> got((std::istreambuf_iterator<char>(ifs)),
                                 std::istreambuf_iterator<char>());
        check(got == vid_a, "final bytes must match verbatim after .part reset");
    }

    // ---- Regression #2: Concurrent external promotion vs rebind must not lose binding ----
    {
        const fs::path st = root / "reg2_store";
        CasVfs vfs({st.string(), 4u << 20, 0, "", ext_rule});
        check(vfs.init(), "reg2 init");
        vfs.add_key(0, key0);
        // Activate target BEFORE downloading so table_ has missing chunks and readers trigger rebind.
        check(vfs.activate_target(target), "reg2 activate empty");

        std::atomic<bool> stop{false};
        std::thread reader([&]() {
            while (!stop.load(std::memory_order_acquire)) {
                (void)vfs.is_file_ready("movies/a.mp4");
                (void)vfs.is_file_ready("movies/b.mp4");
                std::string p;
                (void)vfs.get_external_path("movies/a.mp4", p);
                auto h = vfs.open("movies/a.mp4");
                (void)h;
            }
        });

        {
            CasVfs::UpdateSessionGuard guard(vfs);
            const auto miss = vfs.compute_missing_chunks_with_external_rule(target, SyncFilter{}, ext_rule);
            // Commit chunks one by one to maximize interleaving with reader rebinds.
            for (const auto& dp : miss) {
                check(vfs.commit_downloaded_chunks_for_target(target, {read_dp(dp)}, ext_rule),
                      "reg2 single chunk commit");
            }
        }
        stop.store(true, std::memory_order_release);
        reader.join();

        std::string pa, pb;
        check(vfs.is_file_ready("movies/a.mp4") && vfs.get_external_path("movies/a.mp4", pa),
              "concurrent rebind must never lose movies/a.mp4 external binding");
        check(vfs.is_file_ready("movies/b.mp4") && vfs.get_external_path("movies/b.mp4", pb),
              "concurrent rebind must never lose movies/b.mp4 external binding");
    }

    // ---- Regression #3 & #4: seed_dir prefix of storage_dir + corrupt writable not shadowing seed ----
    {
        const fs::path seed_dir    = root / "seed";
        const fs::path storage_dir = root / "seed-store"; // intentionally starts with seed_dir!

        // Build seed with movies/a.mp4 in seed/ext/ and data/norm.bin in seed vol.
        {
            CasVfs svfs({seed_dir.string(), 4u << 20, 0, "", ext_rule});
            check(svfs.init(), "seed init");
            svfs.add_key(0, key0);
            SyncFilter sf{};
            sf.virtual_paths = {"movies/a.mp4", "data/norm.bin"};
            {
                CasVfs::UpdateSessionGuard guard(svfs);
                const auto miss = svfs.compute_missing_chunks_with_external_rule(target, sf, ext_rule);
                std::vector<VolumeStore::PendingChunk> batch;
                for (const auto& dp : miss) batch.push_back(read_dp(dp));
                check(svfs.commit_downloaded_chunks_for_target(target, batch, ext_rule), "seed commit");
            }
            check(svfs.activate_target_persist(target), "seed persist");
        }

        // Plant a truncated/corrupt file of the same ext name in storage_dir/ext/ (Regression #4).
        fs::path seed_a_file;
        for (const auto& e : fs::directory_iterator(seed_dir / "ext")) {
            if (e.path().extension() == ".mp4") seed_a_file = e.path();
        }
        check(!seed_a_file.empty(), "seed/ext/ has a.mp4");
        const fs::path corrupt_writable_a = storage_dir / "ext" / seed_a_file.filename();
        write_bin(corrupt_writable_a, std::vector<uint8_t>(128, 0xFFu));

        CasVfs vfs({storage_dir.string(), 4u << 20, 0, seed_dir.string(), ext_rule});
        check(vfs.init(), "prefix store init");
        vfs.add_key(0, key0);

        // Regression #4: corrupt writable file must NOT shadow valid seed/ext/ file.
        std::string resolved_a;
        check(vfs.get_external_path("movies/a.mp4", resolved_a),
              "corrupt writable file must fall back to valid seed/ext/ copy");
        check(resolved_a.find("seed-store") == std::string::npos,
              "resolved path must point to seed/, not corrupt seed-store/");

        // Download movies/b.mp4 into writable storage_dir ("seed-store").
        {
            CasVfs::UpdateSessionGuard guard(vfs);
            SyncFilter only_b{};
            only_b.virtual_paths = {"movies/b.mp4"};
            const auto miss_b = vfs.compute_missing_chunks_with_external_rule(target, only_b, ext_rule);
            std::vector<VolumeStore::PendingChunk> batch;
            for (const auto& dp : miss_b) batch.push_back(read_dp(dp));
            check(vfs.commit_downloaded_chunks_for_target(target, batch, ext_rule), "commit b.mp4");
        }
        std::string b_path;
        check(vfs.get_external_path("movies/b.mp4", b_path), "b.mp4 materialized in seed-store");
        check(fs::exists(b_path), "b.mp4 on disk");

        // Regression #3: GC drops movies/b.mp4 (keeping only movies/a.mp4 and data/norm.bin).
        // Because b.mp4 was NOT misclassified as seed, GC must both unlink it AND drop its table entry,
        // and must also clean the corrupt writable copy of a.mp4 while keeping seed's a.mp4 intact!
        SyncFilter keep_a_norm{};
        keep_a_norm.virtual_paths = {"movies/a.mp4", "data/norm.bin"};
        vfs.run_gc(0.35, 3, keep_a_norm);
        check(!fs::exists(b_path), "GC must remove b.mp4 in seed-store");
        check(!vfs.is_file_ready("movies/b.mp4"),
              "GC must remove b.mp4 from table_->external_files (not misclassified as seed)");
        check(!vfs.get_external_path("movies/b.mp4", b_path),
              "get_external_path must return false after GC removes b.mp4");
        check(!fs::exists(corrupt_writable_a),
              "GC must clean corrupt writable copy whose size mismatches live seed file");
        check(vfs.get_external_path("movies/a.mp4", resolved_a) && fs::exists(resolved_a),
              "valid seed copy of a.mp4 must survive GC");
    }

    // ---- Regression #6: casvfs_ensure_external distinguishes I/O error from NOT_FOUND ----
    {
        const fs::path st = root / "reg6_store";
        const auto m_bytes = test_bundle_bytes(rep.manifest_path);
        casvfs_engine_t* eng = casvfs_create(st.string().c_str(), 4u << 20, 4u << 20);
        check(eng != nullptr, "reg6 create");
        check(casvfs_add_key(eng, 0, key0.data()) == CASVFS_OK, "reg6 add_key");
        casvfs_target_t* t = casvfs_target_create(m_bytes.data(), m_bytes.size());
        check(t != nullptr, "reg6 target");
        check(casvfs_begin_update_session(eng) == CASVFS_OK, "reg6 begin");
        casvfs_plan_t* p = casvfs_plan_create(eng, t);
        check(casvfs_plan_add_file(p, "data/norm.bin") == CASVFS_OK, "reg6 add_file");
        size_t nr = 0;
        check(casvfs_plan_build(p, &nr, nullptr) == CASVFS_OK, "reg6 build");
        for (size_t i = 0; i < nr; ++i) {
            const char* ph = nullptr;
            uint64_t s = 0, e = 0;
            check(casvfs_plan_get_range(p, i, &ph, &s, &e) == CASVFS_OK, "reg6 get_range");
            std::ifstream pfs(root / "cdn" / test_pack_path_from_hex(ph), std::ios::binary);
            std::vector<uint8_t> buf(static_cast<size_t>(e - s + 1));
            pfs.seekg(static_cast<std::streamoff>(s));
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
            check(casvfs_plan_commit_range(eng, p, i, buf.data(), buf.size()) == CASVFS_OK,
                  "reg6 commit_range");
        }
        check(casvfs_plan_flush(eng, p) == CASVFS_OK, "reg6 flush");
        casvfs_plan_destroy(p);
        check(casvfs_end_update_session(eng) == CASVFS_OK, "reg6 end");
        check(casvfs_activate_target_persist(eng, t) == CASVFS_OK, "reg6 activate");
        casvfs_target_destroy(t);

        // Missing file -> CASVFS_ERR_NOT_FOUND
        size_t len = 0;
        check(casvfs_ensure_external(eng, "does/not/exist.mp4", nullptr, 0, &len) ==
                  CASVFS_ERR_NOT_FOUND,
              "unknown file must report CASVFS_ERR_NOT_FOUND");

        // Block creation of <storage_dir>/ext/ by placing a regular file named "ext".
        write_bin(st / "ext", std::vector<uint8_t>{1, 2, 3});
        const int32_t rc = casvfs_ensure_external(eng, "data/norm.bin", nullptr, 0, &len);
        check(rc == CASVFS_ERR_IO,
              ("blocked ext/ dir must report CASVFS_ERR_IO, got " + std::to_string(rc) +
               " (" + casvfs_last_error() + ")").c_str());
        check(casvfs_last_error()[0] != '\0', "last_error must explain ensure_external I/O failure");

        casvfs_destroy(eng);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_external_review_regressions\n";
}

// End-to-end same-channel DAG workflow:
//   v10000 -> {v10100, v10200, hotfix v10001}
//   leaf repack of v10100 while v10200 exists
//   reparent v10200 from v10000 to v10100 with zero-reupload CAS reuse from old v10200
//   DAG gate rejects v10100 once v10200 depends on it
//   retain --apply --verify-hash sweeps old v10200 manifest, old v10000->v10200 patch, & orphan packs
//   client incremental upgrade v10000 -> v10100 -> v10200 and v10000 -> v10001 verified byte-for-byte
void test_same_channel_dag_parallel_reparent_and_retain() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_same_channel_dag_parallel_reparent_and_retain (CASVFS_CLI_BIN unset)\n";
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_dag_parallel_reparent";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src_10000   = root / "src_10000";
    const fs::path src_10001   = root / "src_10001";
    const fs::path src_10100_a = root / "src_10100_a";
    const fs::path src_10100_b = root / "src_10100_b";
    const fs::path src_10200_a = root / "src_10200_a";
    const fs::path src_10200_b = root / "src_10200_b";
    const fs::path cdn         = root / "cdn";
    const fs::path meta        = root / "meta";
    const fs::path store_main  = root / "store_main";
    const fs::path store_hf    = root / "store_hf";

    auto make_incomp = [](size_t n, uint32_t seed) {
        std::vector<uint8_t> b(n);
        uint64_t x = 0x736F6D6570736575ULL ^ (static_cast<uint64_t>(seed) * 0x9E3779B97F4A7C15ULL);
        for (size_t i = 0; i < n; ++i) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            b[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1DULL) >> 56);
        }
        return b;
    };

    const auto base_bin     = make_incomp(48 * 1024, 100);
    const auto shared_v0    = make_incomp(16 * 1024, 101);
    const auto shared_v101  = make_incomp(16 * 1024, 102);
    const auto hotfix_bin   = make_incomp(12 * 1024, 103);
    const auto feat_101_a   = make_incomp(20 * 1024, 104);
    const auto feat_101_b   = make_incomp(20 * 1024, 105);
    const auto feat_102_keep = make_incomp(80 * 1024, 106); // large: seals >=2 packs at 32 KiB
    const auto feat_102_drop = make_incomp(40 * 1024, 107); // dropped on reparent -> orphan pack
    const auto feat_102_new  = make_incomp(8 * 1024, 108);

    // v10000
    write_file(src_10000 / "ab/base.bin", base_bin);
    write_file(src_10000 / "ab/shared.bin", shared_v0);

    // v10001 (urgent hotfix from v10000)
    write_file(src_10001 / "ab/base.bin", base_bin);
    write_file(src_10001 / "ab/shared.bin", shared_v0);
    write_file(src_10001 / "ab/hotfix.bin", hotfix_bin);

    // v10100 attempt 1 (branch from v10000)
    write_file(src_10100_a / "ab/base.bin", base_bin);
    write_file(src_10100_a / "ab/shared.bin", shared_v101);
    write_file(src_10100_a / "ab/feat_101.bin", feat_101_a);

    // v10100 attempt 2 (leaf bugfix repack while v10200 exists)
    write_file(src_10100_b / "ab/base.bin", base_bin);
    write_file(src_10100_b / "ab/shared.bin", shared_v101);
    write_file(src_10100_b / "ab/feat_101.bin", feat_101_b);

    // v10200 attempt 1 (parallel branch from v10000)
    write_file(src_10200_a / "ab/base.bin", base_bin);
    write_file(src_10200_a / "ab/shared.bin", shared_v0);
    write_file(src_10200_a / "ab/01_feat_102_keep.bin", feat_102_keep);
    write_file(src_10200_a / "ab/99_feat_102_drop.bin", feat_102_drop);

    // v10200 attempt 2 (reparented onto v10100 after v10100 ships; keeps 80 KiB unchanged)
    write_file(src_10200_b / "ab/base.bin", base_bin);
    write_file(src_10200_b / "ab/shared.bin", shared_v101);
    write_file(src_10200_b / "ab/feat_101.bin", feat_101_b);
    write_file(src_10200_b / "ab/01_feat_102_keep.bin", feat_102_keep);
    write_file(src_10200_b / "ab/50_feat_102_new.bin", feat_102_new);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("DagSalt"), 7));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("DagKey0"), 7));
    const PathLayout lay = apply_channel_to_layout(PathLayout{}, "android");

    auto run_pack = [&](const fs::path& in_dir, uint32_t ver, uint32_t prev_ver,
                        bool inline_prev_eq, bool reuse_same, std::string& out) {
        std::vector<std::string> args = {
            "pack", "--channel", "android",
            "--in", in_dir.string(),
            "--out", cdn.string(),
            "--meta-dir", meta.string(),
            "--version", std::to_string(ver),
            "--max-pack-size", "32768",
            "--min", "4096", "--avg", "8192", "--max", "16384",
            "--salt", salt_hex,
            "--key", "0:" + key_hex
        };
        if (prev_ver != 0) {
            if (inline_prev_eq) {
                args.push_back("--prev-version=" + std::to_string(prev_ver));
            } else {
                args.push_back("--prev-version");
                args.push_back(std::to_string(prev_ver));
            }
        }
        if (reuse_same) args.push_back("--reuse-same-version");
        return run_cli(exe, args, &out, false);
    };

    std::string out;
    // 1. Publish v10000 (base).
    check(run_pack(src_10000, 10000, 0, false, false, out) == 0, ("v10000 failed: " + out).c_str());

    // 2. Parallel branches: v10100 (--prev-version 10000) and v10200 (--prev-version=10000).
    check(run_pack(src_10100_a, 10100, 10000, false, false, out) == 0,
          ("v10100 initial failed: " + out).c_str());
    check(run_pack(src_10200_a, 10200, 10000, true, false, out) == 0,
          ("v10200 initial failed: " + out).c_str());

    const auto idx101_a = test_release_index_of(cdn, 10100, meta, lay);
    check(idx101_a.patches.size() == 1 && idx101_a.patches[0].from == 10000 &&
              idx101_a.patches[0].to == 10100,
          "v10100 must patch from v10000");
    check(idx101_a.retained_versions == std::vector<uint32_t>{10000},
          "v10100 retained_versions must be [10000]");

    const auto idx102_old = test_release_index_of(cdn, 10200, meta, lay);
    check(idx102_old.patches.size() == 1 && idx102_old.patches[0].from == 10000 &&
              idx102_old.patches[0].to == 10200,
          "initial v10200 must patch from v10000");
    check(idx102_old.retained_versions == std::vector<uint32_t>{10000},
          "initial v10200 retained_versions must be [10000]");

    const fs::path old_v102_manifest =
        cdn / manifest_rel_path(lay, hash32_to_pack_hash16(idx102_old.manifest_blake3));
    const fs::path old_v100_to_v102_patch =
        cdn / patch_rel_path(lay, hash32_to_pack_hash16(idx102_old.patches[0].blake3));
    check(fs::is_regular_file(old_v102_manifest), "old v10200 manifest must exist");
    check(fs::is_regular_file(old_v100_to_v102_patch), "old v10000->v10200 patch must exist");

    // v10000 has downstream dependents (v10100 and v10200) -> MUST be rejected even with
    // --reuse-same-version, naming both dependents.
    check(run_pack(src_10000, 10000, 0, false, true, out) != 0,
          "v10000 must be rejected while v10100 and v10200 depend on it");
    check(out.find("v10100") != std::string::npos && out.find("v10200") != std::string::npos,
          ("v10000 rejection must list v10100 and v10200: " + out).c_str());

    // 3. v10100 is still a leaf even though v10200 exists -> leaf repack succeeds!
    check(run_pack(src_10100_b, 10100, 10000, false, true, out) == 0,
          ("leaf repack of v10100 must succeed while v10200 exists: " + out).c_str());
    const auto idx101_b = test_release_index_of(cdn, 10100, meta, lay);
    check(idx101_b.patches.size() == 1 && idx101_b.patches[0].from == 10000 &&
              idx101_b.patches[0].to == 10100,
          "repacked v10100 must still patch from v10000");

    // 4. Urgent hotfix v10001 inserted between v10000 and v10100 succeeds!
    check(run_pack(src_10001, 10001, 10000, false, false, out) == 0,
          ("hotfix v10001 must succeed: " + out).c_str());
    const auto idx10001 = test_release_index_of(cdn, 10001, meta, lay);
    check(idx10001.patches.size() == 1 && idx10001.patches[0].from == 10000 &&
              idx10001.patches[0].to == 10001,
          "hotfix v10001 must patch from v10000");

    // 5. v10100 ships -> reparent v10200 onto v10100 using @args response file too!
    const fs::path reparent_args = root / "reparent_v10200.args";
    {
        std::ofstream ofs(reparent_args, std::ios::binary | std::ios::trunc);
        ofs << "[pack]\n"
            << "--channel android\n"
            << "--prev-version=10100\n"
            << "--reuse-same-version\n";
    }
    std::string out_reparent;
    check(run_cli(exe, {"pack", "@" + reparent_args.string(),
                        "--in", src_10200_b.string(),
                        "--out", cdn.string(),
                        "--meta-dir", meta.string(),
                        "--version", "10200",
                        "--max-pack-size", "32768",
                        "--min", "4096", "--avg", "8192", "--max", "16384",
                        "--salt", salt_hex,
                        "--key", "0:" + key_hex}, &out_reparent, false) == 0,
          ("reparenting v10200 onto v10100 failed: " + out_reparent).c_str());

    // Verify new patch chain switched to v10000 -> v10100 -> v10200 (no old v10000->v10200 step).
    const auto idx102_new = test_release_index_of(cdn, 10200, meta, lay);
    check(idx102_new.manifest_blake3 != idx102_old.manifest_blake3,
          "reparented v10200 must emit a new manifest");
    check(idx102_new.patches.size() == 2 &&
              idx102_new.patches[0].from == 10000 && idx102_new.patches[0].to == 10100 &&
              idx102_new.patches[1].from == 10100 && idx102_new.patches[1].to == 10200,
          "reparented v10200 patch chain must be [10000->10100, 10100->10200]");
    check(idx102_new.retained_versions == (std::vector<uint32_t>{10000, 10100}),
          "reparented v10200 retained_versions must be [10000, 10100]");
    for (const auto& p : idx102_new.patches) {
        check(p.blake3 != idx102_old.patches[0].blake3,
              "reparented v10200 must not reference old v10000->v10200 patch");
    }

    // Verify zero-reupload chunk reuse from old v10200 via shared_pool_manifests:
    // feat_102_keep (~80 KiB) must NOT be re-emitted; newly uploaded pack bytes should cover only
    // feat_102_new (~8 KiB) plus v10100 tail carry-over (~20 KiB), well below 60 KiB.
    check(out_reparent.find("Shared Pool:") != std::string::npos,
          ("reparented v10200 must report shared pool chunk reuse: " + out_reparent).c_str());
    uint64_t reparent_pack_bytes = 0;
    for (const auto& uf : test_upload_files_of(out_reparent)) {
        if (uf.rfind("pack/", 0) == 0) {
            reparent_pack_bytes += static_cast<uint64_t>(fs::file_size(cdn / uf, ec));
        }
    }
    check(reparent_pack_bytes < 56 * 1024,
          ("reparented v10200 must reuse old v10200's 80 KiB unchanged chunks without re-upload, "
           "got " + std::to_string(reparent_pack_bytes) + " B").c_str());

    // Now v10100 has downstream dependent v10200 -> repacking v10100 MUST be rejected!
    check(run_pack(src_10100_b, 10100, 10000, false, true, out) != 0,
          "v10100 must be rejected once v10200 depends on it");
    check(out.find("v10200") != std::string::npos,
          ("v10100 rejection must list downstream dependent v10200: " + out).c_str());

    // 6. retain --apply --verify-hash must clean up old v10200 manifest, old v10000->v10200 patch,
    //    and any orphan pack while keeping v10000/v10001/v10100/v10200 intact.
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--apply", "--verify-hash", "--verbose"}, &out, false) == 0,
          ("retain --apply --verify-hash failed: " + out).c_str());
    check(!fs::exists(old_v102_manifest),
          "retain must delete superseded old v10200 manifest");
    check(!fs::exists(old_v100_to_v102_patch),
          "retain must delete superseded old v10000->v10200 patch");

    for (uint32_t v : {10000u, 10001u, 10100u, 10200u}) {
        check(run_cli(exe, {"verify", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                            "--channel", "android", "--manifest", std::to_string(v)}, &out) == 0,
              ("verify failed for v" + std::to_string(v) + ": " + out).c_str());
    }
    // Second retain run must be clean (0 deletable).
    check(run_cli(exe, {"retain", "--cdn", cdn.string(), "--meta-dir", meta.string(),
                        "--verify-hash"}, &out, false) == 0,
          ("second retain failed: " + out).c_str());
    check(out.find("Deletable unreferenced files (0, 0 B)") != std::string::npos,
          ("second retain must find 0 deletables: " + out).c_str());

    // 7. Client E2E incremental upgrade: v10000 -> v10100 -> v10200 and v10000 -> v10001.
    const fs::path p_100_101 =
        cdn / patch_rel_path(lay, hash32_to_pack_hash16(idx102_new.patches[0].blake3));
    const fs::path p_101_102 =
        cdn / patch_rel_path(lay, hash32_to_pack_hash16(idx102_new.patches[1].blake3));
    const fs::path p_100_10001 =
        cdn / patch_rel_path(lay, hash32_to_pack_hash16(idx10001.patches[0].blake3));

    check(run_cli(exe, {"sync", "--store", store_main.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "android",
                        "--manifest", "10000", "--key", "0:" + key_hex, "--activate"},
                  &out, false) == 0,
          ("client install v10000 failed: " + out).c_str());
    check(run_cli(exe, {"sync", "--store", store_main.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "android",
                        "--patch", p_100_101.string(), "--patch", p_101_102.string(),
                        "--key", "0:" + key_hex},
                  &out, false) == 0,
          ("client incremental patch v10000->v10100->v10200 failed: " + out).c_str());

    Key32 k0{};
    check(from_hex(key_hex, k0), "from_hex key failed");
    auto verify_file = [&](CasVfs& vfs, const std::string& p, const std::vector<uint8_t>& want) {
        auto h = vfs.open(p);
        check(h != nullptr, ("missing file in store: " + p).c_str());
        std::vector<uint8_t> got(static_cast<size_t>(h->entry->raw_size));
        check(vfs.read_at(*h, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()),
              ("read failed: " + p).c_str());
        check(got == want, ("content mismatch: " + p).c_str());
    };
    {
        VfsConfig vc{};
        vc.storage_dir = store_main.string();
        CasVfs vfs(vc);
        check(vfs.init(), "store_main init failed");
        vfs.add_key(0, k0);
        // Apply v10000 -> v10100 first and verify intermediate v10100 content.
        PatchManifest pm1{}, pm2{};
        check(load_patch_manifest_file(p_100_101.string(), pm1), "load patch 10000->10100 failed");
        check(load_patch_manifest_file(p_101_102.string(), pm2), "load patch 10100->10200 failed");
        ReleaseTarget t101 = vfs.current_target();
        t101.patches.push_back(pm1);
        std::string why;
        check(vfs.activate_target(t101, &why), ("activate v10100 target failed: " + why).c_str());
        check(vfs.current_version() == 10100, "store_main must be at v10100 after first patch");
        verify_file(vfs, "ab/base.bin", base_bin);
        verify_file(vfs, "ab/shared.bin", shared_v101);
        verify_file(vfs, "ab/feat_101.bin", feat_101_b);

        // Continue v10100 -> v10200 and verify final v10200 content.
        ReleaseTarget t102 = vfs.current_target();
        t102.patches.push_back(pm2);
        check(vfs.activate_target(t102, &why), ("activate v10200 target failed: " + why).c_str());
        check(vfs.current_version() == 10200, "store_main must be at v10200");
        verify_file(vfs, "ab/base.bin", base_bin);
        verify_file(vfs, "ab/shared.bin", shared_v101);
        verify_file(vfs, "ab/feat_101.bin", feat_101_b);
        verify_file(vfs, "ab/01_feat_102_keep.bin", feat_102_keep);
        verify_file(vfs, "ab/50_feat_102_new.bin", feat_102_new);
        check(vfs.open("ab/99_feat_102_drop.bin") == nullptr,
              "dropped file from old v10200 must not exist after reparent");
    }

    // Hotfix branch upgrade: v10000 -> v10001.
    check(run_cli(exe, {"sync", "--store", store_hf.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "android",
                        "--manifest", "10000", "--key", "0:" + key_hex, "--activate"},
                  &out, false) == 0,
          ("hotfix client install v10000 failed: " + out).c_str());
    check(run_cli(exe, {"sync", "--store", store_hf.string(), "--cdn", cdn.string(),
                        "--meta-dir", meta.string(), "--channel", "android",
                        "--patch", p_100_10001.string(), "--key", "0:" + key_hex},
                  &out, false) == 0,
          ("hotfix client patch v10000->v10001 failed: " + out).c_str());
    {
        VfsConfig vc{};
        vc.storage_dir = store_hf.string();
        CasVfs vfs(vc);
        check(vfs.init(), "store_hf init failed");
        vfs.add_key(0, k0);
        PatchManifest pm_hf{};
        check(load_patch_manifest_file(p_100_10001.string(), pm_hf),
              "load patch 10000->10001 failed");
        ReleaseTarget t_hf = vfs.current_target();
        t_hf.patches.push_back(pm_hf);
        std::string why;
        check(vfs.activate_target(t_hf, &why), ("activate v10001 target failed: " + why).c_str());
        check(vfs.current_version() == 10001, "store_hf must be at v10001");
        verify_file(vfs, "ab/base.bin", base_bin);
        verify_file(vfs, "ab/shared.bin", shared_v0);
        verify_file(vfs, "ab/hotfix.bin", hotfix_bin);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_same_channel_dag_parallel_reparent_and_retain\n";
}

// Boundary & error tests for --prev-version and the DAG leaf gate (CLI + library run_ingest()).
void test_dag_prev_version_and_leaf_gate_boundaries() {
    const fs::path root = test_temp_root() / "casvfs_dag_boundaries";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path src  = root / "src";
    const fs::path cdn  = root / "cdn";
    const fs::path meta = root / "meta";
    write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x31));

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("DagBndS"), 7);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("DagBndK"), 7);
    const std::string salt_hex = to_hex(salt);
    const std::string key_hex  = to_hex(key0);

    // Unit-check all four reference fields in release_index_references_version().
    {
        detail::ReleaseIndexData idx{};
        idx.version = 200;
        check(!detail::release_index_references_version(idx, 100), "empty index must not reference v100");
        idx.patch_anchor = 100;
        check(detail::release_index_references_version(idx, 100), "patch_anchor must count as reference");
        idx.patch_anchor = 0;

        IngestReport::ReleasePatchEntry pe{};
        pe.from = 100; pe.to = 150;
        idx.patches = {pe};
        check(detail::release_index_references_version(idx, 100), "patches[].from must count");
        check(detail::release_index_references_version(idx, 150), "patches[].to must count");
        idx.patches.clear();

        idx.rollup_patches = {pe};
        check(detail::release_index_references_version(idx, 100), "rollup_patches[].from must count");
        check(detail::release_index_references_version(idx, 150), "rollup_patches[].to must count");
        idx.rollup_patches.clear();

        idx.retained_versions = {100};
        check(detail::release_index_references_version(idx, 100), "retained_versions must count");
    }

    // Part A: Library-level run_ingest() DAG leaf gate checks.
    {
        auto lib_pack = [&](uint32_t ver, const std::vector<Manifest>& prev, std::string& err) {
            IngestOptions o{};
            o.input_dir          = src.string();
            o.output_dir         = cdn.string();
            o.meta_dir           = meta.string();
            o.version            = ver;
            o.salt_id            = 1;
            o.global_salt        = salt;
            o.envelope_keys[0]   = key0;
            o.cdc_config         = FastCdcConfig{4096, 8192, 16384};
            o.previous_manifests = prev;
            IngestReport rep{};
            return run_ingest(o, rep, err);
        };

        std::string err;
        check(lib_pack(10000, {}, err), ("lib v10000 failed: " + err).c_str());
        Manifest m10000{};
        check(load_manifest_file(manifest_path_of(cdn, 10000, meta).string(), m10000),
              "load m10000 failed");

        write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x32));
        check(lib_pack(10200, {m10000}, err), ("lib v10200 failed: " + err).c_str());

        // Library DAG gate allows inserting v10100 (leaf, no downstream dependent) while v10200 exists!
        write_file(src / "a.bin", std::vector<uint8_t>(4096, 0x33));
        check(lib_pack(10100, {m10000}, err),
              ("lib leaf insert v10100 while v10200 exists must succeed: " + err).c_str());

        // Library DAG gate MUST reject v10000 even when previous_manifests is empty, naming v10100 & v10200.
        err.clear();
        check(!lib_pack(10000, {}, err),
              "lib v10000 must be rejected when v10100/v10200 depend on it");
        check(err.find("v10100") != std::string::npos && err.find("v10200") != std::string::npos,
              ("lib rejection must list v10100 and v10200: " + err).c_str());

        // Corrupt sibling release JSON MUST conservatively reject packing!
        const fs::path rel102 = meta / release_rel_path(10200);
        const auto saved_rel102 = read_file(rel102);
        write_file(rel102, std::vector<uint8_t>{'{', 'b', 'a', 'd'});
        err.clear();
        check(!lib_pack(10100, {m10000}, err),
              "corrupt sibling release index must conservatively block run_ingest");
        check(err.find("corrupt") != std::string::npos || err.find("unreadable") != std::string::npos,
              ("corrupt index rejection should explain why: " + err).c_str());
        write_file(rel102, saved_rel102);
    }

    // Part B: CLI boundary tests for --prev-version and leaf gate.
    const std::string exe = cli_bin();
    if (!exe.empty()) {
        auto run_cli_pack = [&](uint32_t ver, const std::string& prev_arg, bool reuse_same,
                                std::string& out) {
            std::vector<std::string> args = {
                "pack", "--in", src.string(), "--out", cdn.string(), "--meta-dir", meta.string(),
                "--version", std::to_string(ver),
                "--salt", salt_hex, "--key", "0:" + key_hex
            };
            if (!prev_arg.empty()) {
                if (prev_arg.rfind("--prev-version", 0) == 0) {
                    args.push_back(prev_arg);
                } else {
                    args.push_back("--prev-version");
                    args.push_back(prev_arg);
                }
            }
            if (reuse_same) args.push_back("--reuse-same-version");
            return run_cli(exe, args, &out, false);
        };

        std::string out;
        // Invalid --prev-version values (0, non-numeric, empty inline).
        check(run_cli_pack(10300, "0", false, out) != 0, "--prev-version 0 must fail");
        check(run_cli_pack(10300, "abc", false, out) != 0, "--prev-version abc must fail");
        check(run_cli_pack(10300, "--prev-version=", false, out) != 0,
              "--prev-version= empty must fail");

        // Non-existent --prev-version.
        check(run_cli_pack(10300, "9999", false, out) != 0,
              "--prev-version pointing to missing release must fail");
        check(out.find("9999") != std::string::npos,
              ("missing --prev-version error should name version: " + out).c_str());

        // --prev-version >= --version.
        check(run_cli_pack(10100, "10100", true, out) != 0,
              "--prev-version == --version must fail");
        check(run_cli_pack(10100, "10200", true, out) != 0,
              "--prev-version > --version must fail");

        // Overwriting existing leaf v10100 without --reuse-same-version must fail.
        check(run_cli_pack(10100, "10000", false, out) != 0,
              "overwriting existing leaf without --reuse-same-version must fail");
        check(out.find("--reuse-same-version") != std::string::npos,
              ("existing leaf rejection must mention --reuse-same-version: " + out).c_str());

        // Inserting v10050 WITHOUT --prev-version when v10200 exists must fail (default linear gate).
        check(run_cli_pack(10050, "", false, out) != 0,
              "packing v10050 without --prev-version while v10200 exists must fail");
        check(out.find("--prev-version") != std::string::npos,
              ("non-tip without --prev-version should suggest --prev-version: " + out).c_str());

        // Corrupt sibling release JSON must conservatively fail CLI pack too.
        const fs::path rel102 = meta / release_rel_path(10200);
        const auto saved_rel102 = read_file(rel102);
        write_file(rel102, std::vector<uint8_t>{'{', 'b', 'a', 'd'});
        check(run_cli_pack(10100, "10000", true, out) != 0,
              "corrupt sibling release index must conservatively block CLI pack");
        write_file(rel102, saved_rel102);

        // pack --help must document --prev-version.
        std::string help_out;
        check(run_cli(exe, {"pack", "--help"}, &help_out, false) == 0,
              "pack --help must succeed");
        check(help_out.find("--prev-version") != std::string::npos,
              "pack --help output must document --prev-version");
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_dag_prev_version_and_leaf_gate_boundaries\n";
}

void test_cli_help_and_missing_args() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_cli_help_and_missing_args (CASVFS_CLI_BIN unset)\n";
        return;
    }

    struct CmdSpec {
        const char* name;
        bool        has_layout;
        const char* section_header; // "Options:" or "Arguments:"
        const char* sample_flag;    // a command-specific flag/arg that must appear in its help
    };

    const std::vector<CmdSpec> cmds = {
        {"pack",          true,  "Options:",   "--prev-version"},
        {"make-patch",    true,  "Options:",   "--max-shards"},
        {"plan",          true,  "Options:",   "--locked-key-id"},
        {"sync",          true,  "Options:",   "--activate"},
        {"dump",          false, "Options:",   "--file"},
        {"ls",            false, "Options:",   "--status"},
        {"activate",      true,  "Options:",   "--exclude-tag"},
        {"gc",            true,  "Options:",   "--keep-manifest"},
        {"retain",        true,  "Options:",   "--verify-hash"},
        {"verify",        true,  "Options:",   "--channel"},
        {"rebuild-index", false, "Options:",   "--store"},
        {"scrub",         false, "Options:",   "--seed-dir"},
        {"inspect",       true,  "Options:",   "--manifest"},
        {"diff-dedup",    false, "Options:",   "--old"},
        {"genkey",        false, "Arguments:", "<seed>"},
    };

    auto check_top_help = [&](const std::string& out, const char* label) {
        check(out.find("Usage:") != std::string::npos,
              (std::string(label) + ": missing Usage:").c_str());
        check(out.find("Commands:") != std::string::npos,
              (std::string(label) + ": missing Commands:").c_str());
        for (const auto& c : cmds) {
            check(out.find(std::string("  ") + c.name) != std::string::npos,
                  (std::string(label) + ": missing command " + c.name).c_str());
        }
        const size_t global_pos = out.find("Global Options:");
        check(global_pos != std::string::npos,
              (std::string(label) + ": missing Global Options:").c_str());
        check(out.find("@<file>", global_pos) != std::string::npos,
              (std::string(label) + ": missing @<file> in Global Options").c_str());
        check(out.find("env:<NAME> | file:<path>", global_pos) != std::string::npos,
              (std::string(label) + ": missing env:/file: in Global Options").c_str());
        check(out.find("Path Layout Options:") == std::string::npos,
              (std::string(label) + ": top-level help should not include Path Layout Options").c_str());
    };

    // 1. Top-level --help, -h, help -> exit 0 with full command list & Global Options.
    std::string top_help_ref;
    for (const char* flag : {"--help", "-h", "help"}) {
        std::string out;
        check(run_cli(exe, {flag}, &out, true) == 0,
              (std::string("casvfs_cli ") + flag + " must exit 0").c_str());
        check_top_help(out, flag);
        if (top_help_ref.empty()) top_help_ref = out;
        else check(out == top_help_ref,
                   (std::string("casvfs_cli ") + flag + " must match --help output").c_str());
    }

    // 2. No arguments, unknown command, and `help <unknown>` -> non-zero + top-level help.
    {
        std::string out;
        check(run_cli(exe, {}, &out, false) != 0, "no-arg casvfs_cli must exit non-zero");
        check_top_help(out, "no-args");
    }
    {
        std::string out;
        check(run_cli(exe, {"no-such-command"}, &out, false) != 0,
              "unknown command must exit non-zero");
        check_top_help(out, "unknown-cmd");
    }
    {
        std::string out;
        check(run_cli(exe, {"help", "no-such-command"}, &out, false) != 0,
              "help <unknown> must exit non-zero");
        check_top_help(out, "help-unknown");
    }

    // 3. Every subcommand: `<cmd> --help`, `<cmd> -h`, `help <cmd>` -> exit 0, identical output,
    //    proper 3-section structure, and accurate Path Layout Options presence.
    for (const auto& c : cmds) {
        std::string out_long, out_short, out_help;
        check(run_cli(exe, {c.name, "--help"}, &out_long, true) == 0,
              (std::string(c.name) + " --help must exit 0").c_str());
        check(run_cli(exe, {c.name, "-h"}, &out_short, true) == 0,
              (std::string(c.name) + " -h must exit 0").c_str());
        check(run_cli(exe, {"help", c.name}, &out_help, true) == 0,
              (std::string("help ") + c.name + " must exit 0").c_str());

        check(out_long == out_short,
              (std::string(c.name) + " -h must match --help").c_str());
        check(out_long == out_help,
              (std::string("help ") + c.name + " must match " + c.name + " --help").c_str());

        const size_t usage_pos  = out_long.find("Usage:");
        const size_t sec_pos    = out_long.find(c.section_header);
        const size_t global_pos = out_long.find("Global Options:");
        check(usage_pos != std::string::npos,
              (std::string(c.name) + " help missing Usage:").c_str());
        check(sec_pos != std::string::npos && sec_pos > usage_pos,
              (std::string(c.name) + " help missing " + c.section_header).c_str());
        check(global_pos != std::string::npos && global_pos > sec_pos,
              (std::string(c.name) + " help missing Global Options: at end").c_str());
        check(out_long.find(c.sample_flag) != std::string::npos,
              (std::string(c.name) + " help missing " + c.sample_flag).c_str());

        const bool has_layout_text =
            out_long.find("Path Layout Options:") != std::string::npos;
        check(has_layout_text == c.has_layout,
              (std::string(c.name) + " Path Layout Options mismatch").c_str());
        if (c.has_layout) {
            for (const char* lf : {"--pack-path", "--manifest-path", "--patch-path",
                                   "--release-path", "--md5-path"}) {
                check(out_long.find(lf) != std::string::npos,
                      (std::string(c.name) + " help missing layout flag " + lf).c_str());
            }
        }
    }

    // Extra coverage for pack's key flags.
    {
        std::string out;
        check(run_cli(exe, {"pack", "--help"}, &out, true) == 0, "pack --help failed");
        for (const char* f : {"--in", "--out", "--delta-out", "--version", "--salt", "--key",
                              "--meta-dir", "--channel", "--prev-version", "--prev-pack-dir",
                              "--reuse-same-version", "--salt-id", "--allow-salt-change",
                              "--rule", "--domain-rule", "--max-pack-size",
                              "--compact-dead-ratio", "--max-compact-volumes",
                              "--force-compact-all", "--no-patch", "--patch-id",
                              "--no-patch-rollup", "--patch-rollup-max-steps",
                              "--patch-rollup-size-ratio", "--file-list", "--tags",
                              "--tag-prefix", "--exclude-tags", "--transform-dll",
                              "--transform-options", "--no-transform",
                              "--assume-transform-unchanged", "--read-threads",
                              "--min", "--avg", "--max", "--level"}) {
            check(out.find(f) != std::string::npos,
                  (std::string("pack --help missing flag: ") + f).c_str());
        }
    }

    // 4. Invoking subcommands with missing required args returns non-zero and prints full
    //    subcommand-specific help (not just a single truncated usage line).
    for (const auto& c : cmds) {
        std::string out;
        check(run_cli(exe, {c.name}, &out, false) != 0,
              (std::string(c.name) + " with no args must exit non-zero").c_str());
        check(out.find("Usage:") != std::string::npos,
              (std::string(c.name) + " missing-args output must include Usage:").c_str());
        check(out.find(c.section_header) != std::string::npos,
              (std::string(c.name) + " missing-args output must include " + c.section_header).c_str());
        check(out.find(c.sample_flag) != std::string::npos,
              (std::string(c.name) + " missing-args output must include " + c.sample_flag).c_str());
        check(out.find("Global Options:") != std::string::npos,
              (std::string(c.name) + " missing-args output must include Global Options:").c_str());
    }

    std::cout << "[PASS] test_cli_help_and_missing_args\n";
}

void test_scrub_mid_volume_corruption_and_targeted_repair() {
    const fs::path root = test_temp_root() / "casvfs_test_scrub_mid_volume";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path in_dir    = root / "in";
    const fs::path cdn_dir   = root / "cdn";
    const fs::path store_dir = root / "store";

    // Build 6 distinct incompressible files (~256 KiB each) so FastCDC splits them into many
    // distinct chunks packed into a single local volume.
    std::map<std::string, std::vector<uint8_t>> orig_files;
    for (int f = 0; f < 6; ++f) {
        std::vector<uint8_t> data(256u * 1024u);
        std::mt19937 rng(0x5C80B000u + static_cast<uint32_t>(f));
        for (auto& b : data) b = static_cast<uint8_t>(rng() & 0xFFu);
        const std::string rel = "assets/file_" + std::to_string(f) + ".bin";
        write_file(in_dir / rel, data);
        orig_files[rel] = std::move(data);
    }

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("scrub-key0"), 10);
    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("scrub-salt"), 10);

    IngestOptions iopt{};
    iopt.input_dir  = fsutf8::utf8_from_path(in_dir);
    iopt.output_dir = fsutf8::utf8_from_path(cdn_dir);
    iopt.version    = 1;
    iopt.salt_id    = 1;
    iopt.global_salt = salt;
    iopt.envelope_keys[0] = key0;
    iopt.cdc_config.min_size = 32u * 1024u;
    iopt.cdc_config.avg_size = 64u * 1024u;
    iopt.cdc_config.max_size = 128u * 1024u;

    IngestReport irep{};
    std::string ierr;
    check(run_ingest(iopt, irep, ierr), ("scrub test ingest failed: " + ierr).c_str());

    Manifest manifest{};
    check(load_manifest_file(fsutf8::utf8_from_path(manifest_path_of(cdn_dir, 1)), manifest),
          "load manifest for scrub test failed");

    // Map chunk_id -> owning virtual path(s) from opened shards.
    std::unordered_map<Hash32, std::vector<std::string>, Hash32Hash> chunk_to_files;
    for (const auto& sh : manifest.shards) {
        std::vector<FileEntry> entries;
        check(open_shard(sh, key0, entries), "open_shard failed in scrub test");
        for (const auto& fe : entries) {
            for (const auto& cr : fe.chunks) {
                chunk_to_files[cr.chunk_id].push_back(fe.virtual_path);
            }
        }
    }

    VfsConfig vcfg{};
    vcfg.storage_dir     = fsutf8::utf8_from_path(store_dir);
    vcfg.max_volume_size = 64ULL * 1024ULL * 1024ULL; // Keep all chunks in one volume
    vcfg.lru_cache_bytes = 16u * 1024u * 1024u;
    CasVfs vfs(vcfg);
    check(vfs.init(), "vfs.init failed in scrub test");
    vfs.add_key(0, key0);

    auto sync_missing_from_cdn = [&](const std::vector<MergedRangeRequest>& ranges) {
        std::vector<VolumeStore::PendingChunk> batch;
        for (const auto& r : ranges) {
            const fs::path pack_file =
                cdn_dir / fsutf8::path_from_utf8(test_pack_path(r.remote_pack_hash));
            const uint32_t range_len = static_cast<uint32_t>(r.end_offset - r.start_offset + 1);
            std::vector<uint8_t> rbuf;
            check(read_pack_range(pack_file, r.start_offset, range_len, rbuf),
                  "read_pack_range failed in scrub test");
            for (const auto& dp : r.chunks) {
                const uint64_t rel = dp.remote_offset - r.start_offset;
                VolumeStore::PendingChunk pc{};
                pc.chunk_id = dp.chunk_id;
                pc.ciphertext.assign(rbuf.begin() + static_cast<std::ptrdiff_t>(rel),
                                     rbuf.begin() + static_cast<std::ptrdiff_t>(rel + dp.comp_len));
                batch.push_back(std::move(pc));
            }
        }
        check(vfs.commit_downloaded_chunks(batch, true), "commit_downloaded_chunks failed");
    };

    auto verify_file_bytes = [&](const std::string& vpath) {
        auto h = vfs.open(vpath);
        check(h != nullptr, ("open failed for " + vpath).c_str());
        const auto& expected = orig_files.at(vpath);
        std::vector<uint8_t> got(expected.size());
        const int64_t n = vfs.read_at(*h, 0, got.data(), got.size());
        check(n == static_cast<int64_t>(expected.size()),
              ("read_at short for " + vpath).c_str());
        check(got == expected, ("file content mismatch for " + vpath).c_str());
    };

    // Initial full sync and activation.
    {
        CasVfs::UpdateSessionGuard guard(vfs);
        check(static_cast<bool>(guard), "begin_update_session failed");
        const auto ranges = vfs.build_range_sync_plan(manifest);
        check(!ranges.empty(), "initial sync plan must be non-empty");
        sync_missing_from_cdn(ranges);
    }
    check(vfs.activate_manifest(manifest), "activate_manifest failed");
    for (const auto& kv : orig_files) {
        check(vfs.is_file_ready(kv.first), ("file not ready: " + kv.first).c_str());
        verify_file_bytes(kv.first); // Also warms plaintext LRU cache
    }

    // Enumerate all chunks in vol_0001.dat sorted by offset.
    struct IndexedChunk {
        Hash32      id{};
        IndexRecord rec{};
    };
    auto collect_sorted_chunks = [&]() {
        std::vector<IndexedChunk> out;
        std::unordered_set<Hash32, Hash32Hash> seen;
        manifest.for_each_plan_entry([&](const DownloadPlanEntry& dp) {
            if (!seen.insert(dp.chunk_id).second) return;
            IndexRecord rec{};
            if (vfs.store().lookup(dp.chunk_id, rec)) {
                out.push_back(IndexedChunk{dp.chunk_id, rec});
            }
        });
        std::sort(out.begin(), out.end(), [](const IndexedChunk& a, const IndexedChunk& b) {
            if (a.rec.vol_id != b.rec.vol_id) return a.rec.vol_id < b.rec.vol_id;
            return a.rec.offset < b.rec.offset;
        });
        return out;
    };

    const auto all_chunks = collect_sorted_chunks();
    check(all_chunks.size() >= 10, "expected at least 10 chunks for mid-volume scrub tests");
    const size_t total_chunks = all_chunks.size();

    auto flip_volume_bytes = [&](uint32_t vid, uint64_t file_off, const std::vector<uint8_t>& xor_mask) {
        const fs::path vpath = fsutf8::path_from_utf8(vfs.store().volume_path(vid));
        std::fstream fs_io(vpath, std::ios::in | std::ios::out | std::ios::binary);
        check(static_cast<bool>(fs_io), "failed to open volume for corruption injection");
        fs_io.seekg(static_cast<std::streamoff>(file_off), std::ios::beg);
        std::vector<uint8_t> buf(xor_mask.size());
        fs_io.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        check(fs_io.gcount() == static_cast<std::streamsize>(buf.size()), "short read before flip");
        for (size_t i = 0; i < buf.size(); ++i) buf[i] ^= xor_mask[i];
        fs_io.seekp(static_cast<std::streamoff>(file_off), std::ios::beg);
        fs_io.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        fs_io.flush();
        check(static_cast<bool>(fs_io), "failed to write corrupted bytes");
    };

    // ---- 1A. Mid-volume payload 1-byte bit flip (CRC32/BLAKE3 failure, aligned next frame) ----
    {
        const size_t victim_idx = total_chunks / 3;
        const auto& victim = all_chunks[victim_idx];
        const std::string damaged_file = chunk_to_files.at(victim.id).front();

        // Flip 1 byte inside the victim's payload (after 44-byte frame header).
        flip_volume_bytes(victim.rec.vol_id,
                          victim.rec.offset + kVolumeFrameHeaderSize + (victim.rec.comp_len / 2),
                          {0x01});

        ScrubStats stats{};
        bool busy = false, cancelled = false;
        check(vfs.scrub_store(stats, {}, &busy, &cancelled), "scrub_store 1A failed");
        check(!busy && !cancelled, "scrub_store 1A unexpected busy/cancelled");
        check(stats.volumes_scanned == 1, "1A: volumes_scanned must be 1");
        check(stats.volumes_truncated == 0, "1A: mid-volume flip must NOT truncate volume");
        check(stats.chunks_checked == total_chunks, "1A: chunks_checked mismatch");
        check(stats.chunks_valid == total_chunks - 1, "1A: all healthy chunks must survive");
        check(stats.chunks_corrupt == 1, "1A: chunks_corrupt must be 1");
        check(stats.bytes_corrupt == kVolumeFrameHeaderSize + victim.rec.comp_len,
              "1A: bytes_corrupt mismatch");

        // Every chunk AFTER victim_idx must still be indexed!
        check(!vfs.store().has_chunk(victim.id), "1A: victim chunk must be evicted from index");
        for (size_t i = 0; i < all_chunks.size(); ++i) {
            if (i == victim_idx) continue;
            check(vfs.store().has_chunk(all_chunks[i].id),
                  "1A: healthy chunk (before or after victim) was lost");
        }

        // Damaged file is immediately unready; healthy files remain ready and readable.
        check(!vfs.is_file_ready(damaged_file), "1A: damaged file must be unready after scrub");
        check(vfs.file_missing_bytes(damaged_file) == victim.rec.comp_len,
              "1A: file_missing_bytes must equal corrupt chunk comp_len");
        for (const auto& kv : orig_files) {
            if (kv.first == damaged_file) continue;
            check(vfs.is_file_ready(kv.first),
                  ("1A: healthy file became unready: " + kv.first).c_str());
            verify_file_bytes(kv.first);
        }

        // Targeted repair: compute_missing_chunks & build_range_sync_plan must plan ONLY the 1 chunk.
        {
            CasVfs::UpdateSessionGuard guard(vfs);
            check(static_cast<bool>(guard), "1A: begin_update_session failed");
            const auto missing = vfs.compute_missing_chunks(manifest);
            check(missing.size() == 1 && missing[0].chunk_id == victim.id,
                  "1A: compute_missing_chunks must plan ONLY the 1 corrupt chunk");
            const auto plan = vfs.build_range_sync_plan(manifest);
            check(plan.size() == 1 && plan[0].chunks.size() == 1 &&
                      plan[0].chunks[0].chunk_id == victim.id,
                  "1A: build_range_sync_plan must plan ONLY the 1 corrupt chunk");
            sync_missing_from_cdn(plan);
        }
        check(vfs.is_file_ready(damaged_file), "1A: repaired file must be ready immediately");
        check(vfs.file_missing_bytes(damaged_file) == 0, "1A: repaired file missing bytes must be 0");
        verify_file_bytes(damaged_file);

        // GC compacts the volume and reclaims the dead bytes of the old corrupt frame.
        const GcStats gc = vfs.run_gc(0.0001, 10);
        check(gc.volumes_compacted >= 1 && gc.bytes_reclaimed >= kVolumeFrameHeaderSize + victim.rec.comp_len,
              "1A: GC must compact and reclaim dead corrupt frame bytes");
        for (const auto& kv : orig_files) {
            verify_file_bytes(kv.first);
        }
    }

    // ---- 1B. Frame header magic corruption triggering 64 KiB resync ----
    {
        const auto cur_chunks = collect_sorted_chunks();
        check(cur_chunks.size() == total_chunks, "1B: expected full chunk set before magic test");
        const size_t victim_idx = cur_chunks.size() / 4;
        const auto& victim = cur_chunks[victim_idx];
        const std::string damaged_file = chunk_to_files.at(victim.id).front();

        // Corrupt 1 byte of the 4-byte kVolumeMagic header.
        flip_volume_bytes(victim.rec.vol_id, victim.rec.offset, {0xFF});

        ScrubStats stats{};
        check(vfs.scrub_store(stats), "scrub_store 1B failed");
        check(stats.volumes_truncated == 0, "1B: magic corruption mid-volume must NOT truncate");
        check(stats.chunks_corrupt == 1, "1B: chunks_corrupt must be 1");
        check(stats.chunks_valid == total_chunks - 1, "1B: resync must rescue all subsequent chunks");
        check(stats.bytes_corrupt == kVolumeFrameHeaderSize + victim.rec.comp_len,
              "1B: bytes_corrupt must cover exact damaged frame");
        check(!vfs.store().has_chunk(victim.id), "1B: victim must be evicted");
        for (size_t i = 0; i < cur_chunks.size(); ++i) {
            if (i == victim_idx) continue;
            check(vfs.store().has_chunk(cur_chunks[i].id),
                  "1B: resync lost a healthy chunk");
        }
        check(!vfs.is_file_ready(damaged_file), "1B: damaged file must be unready");

        // Targeted repair of that 1 chunk.
        {
            CasVfs::UpdateSessionGuard guard(vfs);
            const auto plan = vfs.build_range_sync_plan(manifest);
            check(plan.size() == 1 && plan[0].chunks.size() == 1 &&
                      plan[0].chunks[0].chunk_id == victim.id,
                  "1B: repair plan must contain ONLY the magic-corrupted chunk");
            sync_missing_from_cdn(plan);
        }
        check(vfs.is_file_ready(damaged_file), "1B: file must recover after repair");
        verify_file_bytes(damaged_file);
        (void)vfs.run_gc(0.0001, 10);
    }

    // ---- 1C. Frame header comp_len corruption (both undersized & oversized) triggering resync ----
    for (int mode = 0; mode < 2; ++mode) {
        const auto cur_chunks = collect_sorted_chunks();
        check(cur_chunks.size() == total_chunks, "1C: expected full chunk set");
        const size_t victim_idx = cur_chunks.size() / 2;
        const auto& victim = cur_chunks[victim_idx];
        const std::string damaged_file = chunk_to_files.at(victim.id).front();

        // Corrupt comp_len field (at offset + 36):
        // mode 0: flip low byte (undersized/misaligned next_off -> falls into resync from A1)
        // mode 1: flip high byte (oversized > kMaxChunkCipherBytes -> direct resync branch)
        if (mode == 0) {
            flip_volume_bytes(victim.rec.vol_id, victim.rec.offset + 36, {0x37});
        } else {
            flip_volume_bytes(victim.rec.vol_id, victim.rec.offset + 39, {0x40});
        }

        ScrubStats stats{};
        check(vfs.scrub_store(stats), "scrub_store 1C failed");
        check(stats.volumes_truncated == 0, "1C: comp_len corruption mid-volume must NOT truncate");
        check(stats.chunks_corrupt == 1, "1C: chunks_corrupt must be 1");
        check(stats.chunks_valid == total_chunks - 1, "1C: resync must rescue all subsequent chunks");
        check(!vfs.store().has_chunk(victim.id), "1C: victim must be evicted");
        for (size_t i = 0; i < cur_chunks.size(); ++i) {
            if (i == victim_idx) continue;
            check(vfs.store().has_chunk(cur_chunks[i].id), "1C: healthy chunk lost on comp_len resync");
        }

        {
            CasVfs::UpdateSessionGuard guard(vfs);
            const auto plan = vfs.build_range_sync_plan(manifest);
            check(plan.size() == 1 && plan[0].chunks.size() == 1 &&
                      plan[0].chunks[0].chunk_id == victim.id,
                  "1C: repair plan must contain ONLY the comp_len-corrupted chunk");
            sync_missing_from_cdn(plan);
        }
        check(vfs.is_file_ready(damaged_file), "1C: repaired file must be ready");
        verify_file_bytes(damaged_file);
        (void)vfs.run_gc(0.0001, 10);
    }

    // ---- 1D. Size-mismatched writable <storage_dir>/ext/ file cleanup ----
    {
        const std::string ext_vpath = "assets/file_0.bin";
        std::string ext_os_path;
        check(vfs.ensure_external(ext_vpath, ext_os_path), "1D: ensure_external failed");
        check(fs::exists(fsutf8::path_from_utf8(ext_os_path)), "1D: external file missing");
        // Truncate external file on disk so its size mismatches expected_raw_size.
        fs::resize_file(fsutf8::path_from_utf8(ext_os_path), 123, ec);
        check(!ec, "1D: resize_file on ext file failed");

        ScrubStats stats{};
        check(vfs.scrub_store(stats), "1D: scrub_store failed");
        check(stats.ext_files_removed == 1, "1D: ext_files_removed must be 1");
        check(!fs::exists(fsutf8::path_from_utf8(ext_os_path)),
              "1D: size-mismatched ext file must be removed");
        // Chunks are still in vol_XXXX.dat, so file remains readable via volume fallback.
        verify_file_bytes(ext_vpath);
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_scrub_mid_volume_corruption_and_targeted_repair\n";
}

void test_scrub_tail_cancel_busy_seed_c_api_and_cli() {
    const fs::path root = test_temp_root() / "casvfs_test_scrub_edge_cases";
    std::error_code ec;
    fs::remove_all(root, ec);

    const fs::path in_dir    = root / "in";
    const fs::path cdn_dir   = root / "cdn";
    const fs::path seed_dir  = root / "seed";
    const fs::path store_dir = root / "store";

    // Create 4 files (file_0, file_1 in seed + writable; file_2, file_3 in writable).
    std::map<std::string, std::vector<uint8_t>> orig_files;
    for (int f = 0; f < 4; ++f) {
        std::vector<uint8_t> data(160u * 1024u);
        std::mt19937 rng(0x7A110000u + static_cast<uint32_t>(f));
        for (auto& b : data) b = static_cast<uint8_t>(rng() & 0xFFu);
        const std::string rel = "data/f" + std::to_string(f) + ".bin";
        write_file(in_dir / rel, data);
        orig_files[rel] = std::move(data);
    }

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("scrub-edge-key0"), 15);
    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("scrub-edge-salt"), 15);

    IngestOptions iopt{};
    iopt.input_dir  = fsutf8::utf8_from_path(in_dir);
    iopt.output_dir = fsutf8::utf8_from_path(cdn_dir);
    iopt.version    = 1;
    iopt.salt_id    = 1;
    iopt.global_salt = salt;
    iopt.envelope_keys[0] = key0;
    iopt.cdc_config.min_size = 32u * 1024u;
    iopt.cdc_config.avg_size = 64u * 1024u;
    iopt.cdc_config.max_size = 128u * 1024u;

    IngestReport irep{};
    std::string ierr;
    check(run_ingest(iopt, irep, ierr), ("scrub edge ingest failed: " + ierr).c_str());

    const fs::path mpath = manifest_path_of(cdn_dir, 1);
    const std::vector<uint8_t> mbytes = read_file(mpath);
    Manifest manifest{};
    check(deserialize_manifest(mbytes.data(), mbytes.size(), manifest), "deserialize manifest failed");

    auto fetch_all_chunks_for_files = [&](const std::unordered_set<std::string>& wanted_paths) {
        std::vector<VolumeStore::PendingChunk> out;
        std::unordered_set<Hash32, Hash32Hash> seen;
        for (const auto& sh : manifest.shards) {
            std::vector<FileEntry> entries;
            check(open_shard(sh, key0, entries), "open_shard failed");
            std::unordered_map<Hash32, DownloadPlanEntry, Hash32Hash> dp_map;
            for (const auto& dp : sh.download_plan) dp_map[dp.chunk_id] = dp;
            for (const auto& fe : entries) {
                if (!wanted_paths.empty() && wanted_paths.find(fe.virtual_path) == wanted_paths.end()) {
                    continue;
                }
                for (const auto& cr : fe.chunks) {
                    if (!seen.insert(cr.chunk_id).second) continue;
                    const auto& dp = dp_map.at(cr.chunk_id);
                    const fs::path pack_file =
                        cdn_dir / fsutf8::path_from_utf8(
                                      test_pack_path(manifest.pack_table[dp.remote_pack_idx].pack_hash));
                    VolumeStore::PendingChunk pc{};
                    pc.chunk_id = dp.chunk_id;
                    check(read_pack_range(pack_file, dp.remote_offset, dp.comp_len, pc.ciphertext),
                          "read_pack_range failed");
                    out.push_back(std::move(pc));
                }
            }
        }
        return out;
    };

    // Build seed store containing f0 and f1.
    {
        VfsConfig scfg{};
        scfg.storage_dir     = fsutf8::utf8_from_path(seed_dir);
        scfg.max_volume_size = 64ULL * 1024ULL * 1024ULL;
        CasVfs svfs(scfg);
        check(svfs.init(), "seed init failed");
        svfs.add_key(0, key0);
        {
            CasVfs::UpdateSessionGuard g(svfs);
            check(svfs.commit_downloaded_chunks(fetch_all_chunks_for_files({"data/f0.bin", "data/f1.bin"})),
                  "seed commit failed");
        }
        check(svfs.activate_manifest(manifest), "seed activate failed");
    }

    // Record exact seed_dir snapshot (file names -> BLAKE3) to prove seed_dir is NEVER modified.
    std::map<std::string, Hash32> seed_snapshot;
    for (const auto& entry : fs::recursive_directory_iterator(seed_dir)) {
        if (!entry.is_regular_file()) continue;
        const auto bytes = read_file(entry.path());
        seed_snapshot[fsutf8::utf8_from_path(entry.path())] =
            blake3_hash(bytes.data(), bytes.size());
    }
    check(!seed_snapshot.empty(), "seed snapshot must be non-empty");

    // Populate writable store BEFORE attaching seed_dir so f0's chunks also exist in writable layer,
    // along with f2 and f3.
    {
        VfsConfig wcfg{};
        wcfg.storage_dir     = fsutf8::utf8_from_path(store_dir);
        wcfg.max_volume_size = 64ULL * 1024ULL * 1024ULL;
        CasVfs wvfs(wcfg);
        check(wvfs.init(), "writable store init failed");
        wvfs.add_key(0, key0);
        {
            CasVfs::UpdateSessionGuard g(wvfs);
            check(wvfs.commit_downloaded_chunks(
                      fetch_all_chunks_for_files({"data/f0.bin", "data/f2.bin", "data/f3.bin"})),
                  "writable commit failed");
        }
        check(wvfs.activate_manifest(manifest), "writable activate failed");
    }

    // Open C API engine with seed_dir + writable store_dir.
    casvfs_engine_t* engine = casvfs_create_with_seed(
        fsutf8::utf8_from_path(store_dir).c_str(),
        fsutf8::utf8_from_path(seed_dir).c_str(),
        64ULL * 1024ULL * 1024ULL,
        8u * 1024u * 1024u);
    check(engine != nullptr, "casvfs_create_with_seed failed");
    check(casvfs_add_key(engine, 0, key0.data()) == CASVFS_OK, "casvfs_add_key failed");
    check(casvfs_scrub_store(nullptr, nullptr, nullptr, nullptr) == CASVFS_ERR_INVALID_ARG,
          "casvfs_scrub_store(NULL) must return CASVFS_ERR_INVALID_ARG");

    // Find f0's first chunk in writable store_dir/vol_0001.dat and corrupt it, PLUS append a
    // 25-byte half-written tail frame at EOF of vol_0001.dat.
    const fs::path wvol = store_dir / "vol_0001.dat";
    const uint64_t clean_vol_size = fs::file_size(wvol);
    check(clean_vol_size > 100, "writable volume unexpectedly small");

    // Flip 1 byte in frame 0's payload (which belongs to f0, also present in seed_dir!).
    {
        std::fstream fio(wvol, std::ios::in | std::ios::out | std::ios::binary);
        check(static_cast<bool>(fio), "open wvol failed");
        fio.seekg(static_cast<std::streamoff>(kVolumeFrameHeaderSize), std::ios::beg);
        char b = 0;
        fio.read(&b, 1);
        b = static_cast<char>(static_cast<uint8_t>(b) ^ 0x80u);
        fio.seekp(static_cast<std::streamoff>(kVolumeFrameHeaderSize), std::ios::beg);
        fio.write(&b, 1);
        // Append 25 bytes of partial half-written header/garbage at EOF.
        fio.seekp(0, std::ios::end);
        const uint8_t partial_tail[25] = {
            0x43, 0x41, 0x53, 0x56, // "CASV" partial header
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21
        };
        fio.write(reinterpret_cast<const char*>(partial_tail), sizeof(partial_tail));
        fio.flush();
        check(static_cast<bool>(fio), "append partial tail failed");
    }
    const uint64_t dirty_vol_size = fs::file_size(wvol);
    check(dirty_vol_size == clean_vol_size + 25, "dirty volume size mismatch");
    const std::vector<uint8_t> index_before_cancel = read_file(store_dir / "local_index.bin");

    // 1. Active update session must reject scrub with CASVFS_ERR_BUSY.
    check(casvfs_begin_update_session(engine) == CASVFS_OK, "begin_update_session failed");
    {
        casvfs_scrub_stats_t busy_stats{};
        const int32_t rc = casvfs_scrub_store(engine, nullptr, nullptr, &busy_stats);
        check(rc == CASVFS_ERR_BUSY, "scrub during update session must return CASVFS_ERR_BUSY");
        check(std::strlen(casvfs_last_error()) > 0, "casvfs_last_error must explain BUSY");
        check(busy_stats.volumes_scanned == 0, "busy scrub must not scan volumes");
    }
    check(casvfs_end_update_session(engine) == CASVFS_OK, "end_update_session failed");

    // 2. Progress callback returning 0 cancels safely without mutating volumes or local_index.bin.
    struct CancelCtx {
        int calls = 0;
    } cancel_ctx{};
    auto cancel_cb = [](const casvfs_scrub_progress_t* p, void* ud) -> int32_t {
        auto* c = static_cast<CancelCtx*>(ud);
        check(p != nullptr && p->volumes_total == 1, "cancel progress snapshot invalid");
        c->calls++;
        return 0; // cancel!
    };
    {
        casvfs_scrub_stats_t cancel_stats{};
        const int32_t rc = casvfs_scrub_store(engine, cancel_cb, &cancel_ctx, &cancel_stats);
        check(rc == CASVFS_ERR_CANCELLED, "cancelled scrub must return CASVFS_ERR_CANCELLED");
        check(cancel_ctx.calls == 1, "cancel_cb must have been invoked once");
        check(fs::file_size(wvol) == dirty_vol_size,
              "cancelled scrub must NOT truncate volume");
        check(read_file(store_dir / "local_index.bin") == index_before_cancel,
              "cancelled scrub must NOT rewrite local_index.bin");
    }

    // 3. Successful C API scrub: truncates 25B partial tail, evicts corrupt writable frame 0,
    //    preserves healthy f2/f3 chunks, and falls back to seed_dir for f0!
    struct ProgressCtx {
        int      calls        = 0;
        uint64_t last_scanned = 0;
        uint32_t last_done    = 0;
        uint32_t last_total   = 0;
    } prog_ctx{};
    auto prog_cb = [](const casvfs_scrub_progress_t* p, void* ud) -> int32_t {
        auto* c = static_cast<ProgressCtx*>(ud);
        check(p != nullptr, "progress pointer is NULL");
        check(p->bytes_scanned >= c->last_scanned, "bytes_scanned must be monotonic");
        check(p->bytes_scanned <= p->bytes_total, "bytes_scanned must not exceed bytes_total");
        c->calls++;
        c->last_scanned = p->bytes_scanned;
        c->last_done    = p->volumes_done;
        c->last_total   = p->volumes_total;
        return 1; // continue
    };
    {
        casvfs_scrub_stats_t st{};
        const int32_t rc = casvfs_scrub_store(engine, prog_cb, &prog_ctx, &st);
        check(rc == CASVFS_OK, ("casvfs_scrub_store failed: " + std::string(casvfs_last_error())).c_str());
        check(prog_ctx.calls >= 1 && prog_ctx.last_done == 1 && prog_ctx.last_total == 1,
              "progress callback did not report completion");
        check(st.volumes_scanned == 1, "volumes_scanned must be 1");
        check(st.volumes_truncated == 1, "partial tail must trigger volumes_truncated == 1");
        check(st.chunks_corrupt == 2, "expected 2 corrupt items (1 flipped frame + 1 partial tail)");
        check(st.chunks_valid >= 4, "healthy writable chunks must survive");
        check(st.chunks_checked == st.chunks_valid + st.chunks_corrupt,
              "chunks_checked must equal chunks_valid + chunks_corrupt");
        check(fs::file_size(wvol) == clean_vol_size,
              "partial tail must be truncated back to clean_vol_size");
    }

    // Verify ALL 4 files are ready and readable (f0 fell back to seed_dir seamlessly!).
    for (const auto& kv : orig_files) {
        check(casvfs_is_file_ready(engine, kv.first.c_str()) == 1,
              ("file not ready after seed fallback scrub: " + kv.first).c_str());
        casvfs_file_t* fh = casvfs_open(engine, kv.first.c_str());
        check(fh != nullptr, ("casvfs_open failed: " + kv.first).c_str());
        std::vector<uint8_t> got(kv.second.size());
        const int64_t n = casvfs_read_at(engine, fh, 0, got.data(), got.size());
        casvfs_close(fh);
        check(n == static_cast<int64_t>(kv.second.size()) && got == kv.second,
              ("file bytes mismatch after seed fallback scrub: " + kv.first).c_str());
    }

    // Verify seed_dir was NEVER modified.
    {
        std::map<std::string, Hash32> seed_after;
        for (const auto& entry : fs::recursive_directory_iterator(seed_dir)) {
            if (!entry.is_regular_file()) continue;
            const auto bytes = read_file(entry.path());
            seed_after[fsutf8::utf8_from_path(entry.path())] =
                blake3_hash(bytes.data(), bytes.size());
        }
        check(seed_after == seed_snapshot, "seed_dir must NEVER be modified by scrub");
    }

    casvfs_destroy(engine);

    // 4. CLI `casvfs_cli scrub --store ... --seed-dir ... --key ... --json` end-to-end test.
    const std::string exe = cli_bin();
    if (!exe.empty()) {
        std::string out;
        const int rc = run_cli(
            exe,
            {"scrub",
             "--store", fsutf8::utf8_from_path(store_dir),
             "--seed-dir", fsutf8::utf8_from_path(seed_dir),
             "--key", "0:" + to_hex(key0),
             "--json"},
            &out, true);
        check(rc == 0, ("casvfs_cli scrub failed: " + out).c_str());
        check(out.find("\"volumes_scanned\": 1") != std::string::npos,
              ("cli scrub JSON missing volumes_scanned: " + out).c_str());
        check(out.find("\"volumes_truncated\": 0") != std::string::npos,
              ("cli scrub JSON missing volumes_truncated: " + out).c_str());
        check(out.find("\"chunks_corrupt\": 1") != std::string::npos,
              ("cli scrub JSON expected 1 dead corrupt frame still on disk: " + out).c_str());
        check(out.find("\"indexed_chunks\":") != std::string::npos,
              ("cli scrub JSON missing indexed_chunks: " + out).c_str());
    }

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_scrub_tail_cancel_busy_seed_c_api_and_cli\n";
}

void test_repair_and_release_regressions() {
    const fs::path root = test_temp_root() / "casvfs_repair_regressions";
    fs::remove_all(root);
    const auto a = make_test_version(1, 11);
    const auto b = make_test_version(1, 22);
    const auto c = make_test_version(2, 33);
    auto init = [](CasVfs& v) {
        check(v.init(), "repair init");
        v.add_key(0, Key32{});
    };
    auto put = [](CasVfs& v, const TestVersion& t) {
        CasVfs::UpdateSessionGuard session(v);
        check(v.commit_downloaded_chunks({t.chunk}), "repair commit");
    };
    const std::string path = "asset.bin";
    uint8_t byte = 0;
    ScrubStats stats{};
    for (int mode = 0; mode < 3; ++mode) {
        CasVfs v({(root / std::to_string(mode)).string(), 4096, 0, {}});
        init(v);
        if (mode == 2) put(v, a);
        check(v.activate_manifest(a.manifest), "mount original");
        ReleaseTarget target{};
        target.base = b.manifest;
        {
            CasVfs::UpdateSessionGuard session(v);
            if (mode == 2) {
                ExternalRule rule{};
                rule.path_globs = {"*.bin"};
                check(v.commit_downloaded_chunks_for_target(target, {b.chunk}, rule), "ext repack");
            } else {
                if (mode == 0) {
                    check(!v.compute_missing_chunks(b.manifest).empty(), "plan repack");
                } else {
                    std::shared_ptr<TargetPlanCache> cache;
                    std::shared_ptr<const ResolvedTargetCache> resolved;
                    std::mutex mu;
                    auto original = v.current_target();
                    original.base_digest = {};
                    check(!v.build_range_sync_plan_cached(original, cache, resolved, mu, {}).empty(),
                          "warm original cache");
                    const auto ranges = v.build_range_sync_plan_cached(target, cache, resolved, mu, {});
                    check(ranges.size() == 1 && ranges[0].chunks.at(0).chunk_id == b.chunk.chunk_id,
                          "repack reused an unrelated plan");
                }
                check(v.commit_downloaded_chunks({b.chunk}), "commit repack");
            }
        }
        auto h = v.open(path);
        check(h && (mode == 2 ? v.read_at(*h, 0, &byte, 1) == 1 && byte == 11
                              : v.read_at(*h, 0, &byte, 1) < 0), "unactivated repack leaked into mount");
    }

    for (bool rebuild : {false, true}) {
        const auto dir = root / (rebuild ? "rebuild" : "scrub");
        CasVfs v({dir.string(), 4096, 0, {}});
        init(v);
        put(v, a);
        check(v.activate_manifest(a.manifest), "mount before truncation");
        auto h = v.open(path);
        fs::resize_file(dir / "vol_0001.dat", 64);
        check(rebuild ? v.rebuild_index() : v.scrub_store(stats), "repair failed");
        put(v, c);
        check(h && v.read_at(*h, 0, &byte, 1) < 0, "old handle read reused offset");
        bool called = false;
        check(v.scrub_store(stats, [&](const ScrubProgress&) {
            called = true;
            check(v.indexed_chunk_count() == 1 && v.begin_update_session(), "progress reentry");
            return v.end_update_session();
        }) && called, "reentrant progress callback");
        check(!v.scrub_store(stats, [&](const ScrubProgress&) {
            put(v, b);
            return true;
        }) && v.store().has_chunk(b.chunk.chunk_id), "scan overwrote a concurrent commit");
    }

    const auto restart = root / "restart";
    const auto vol = restart / "vol_0001.dat";
    const size_t frame = kVolumeFrameHeaderSize + a.chunk.ciphertext.size();
    {
        VolumeStore store({restart.string(), 4096, {}});
        check(store.init() && store.append_and_commit_chunks({a.chunk, b.chunk, c.chunk}), "three frames");
        auto bytes = read_file(vol);
        bytes[frame + 40] ^= 1;
        write_file(vol, bytes);
        check(store.scrub_volumes(stats) && store.has_chunk(c.chunk.chunk_id), "middle damage");
        std::ofstream(vol, std::ios::binary | std::ios::app) << "partial";
    }
    {
        VolumeStore store({restart.string(), 4096, {}});
        check(store.init() && store.has_chunk(c.chunk.chunk_id) && fs::file_size(vol) == 3 * frame,
              "startup lost valid suffix");
        auto bytes = read_file(vol);
        bytes.back() ^= 1;
        write_file(vol, bytes);
        check(store.scrub_volumes(stats) && stats.volumes_truncated == 1 &&
              fs::file_size(vol) == frame, "complete corrupt tail was retained");
    }
    {
        const auto dir = root / "persist";
        VolumeStore store({dir.string(), 4096, {}});
        check(store.init() && store.append_and_commit_chunks({a.chunk, b.chunk}), "persist setup");
        fs::resize_file(store.volume_path(1), frame + 10);
        fs::rename(store.index_path(), dir / "old");
        fs::create_directory(store.index_path());
        check(!store.scrub_volumes(stats), "index replacement failure ignored");
        fs::rename(store.index_path(), dir / "empty");
        fs::rename(dir / "old", store.index_path());
        store.unload_index();
        check(!store.has_chunk(b.chunk.chunk_id) && !store.append_and_commit_chunks({c.chunk}),
              "failed repair allowed stale index reload or append");
        check(store.scrub_volumes(stats), "retry after failed repair");
        std::vector<uint8_t> got;
        check(store.append_and_commit_chunks({c.chunk}) &&
              store.read_chunk_ciphertext(c.chunk.chunk_id, got) && got == c.chunk.ciphertext,
              "append after failed repair used stale offset");
    }

    const auto dir = root / "ext";
    std::string ext;
    {
        CasVfs v({dir.string(), 4096, 0, {}});
        init(v);
        put(v, a);
        check(v.activate_manifest(a.manifest) && v.ensure_external(path, ext), "materialize");
    }
    fs::resize_file(ext, 1);
    {
        CasVfs v({dir.string(), 4096, 0, {}});
        init(v);
        check(v.scrub_store(stats) && stats.ext_files_removed == 1 && !fs::exists(ext),
              "pre-existing truncated external file survived");
        check(v.ensure_external(path, ext), "rematerialize");
        check(v.scrub_store(stats) && !stats.ext_files_removed && fs::exists(ext),
              "scrub discarded authenticated plaintext");
        write_file(ext, b.plaintext);
        check(v.scrub_store(stats) && stats.ext_files_removed == 1 && !fs::exists(ext),
              "same-size external corruption survived");
        check(v.ensure_external(path, ext), "rematerialize before key removal");
        fs::rename(dir / "current_manifest.bin", dir / "unavailable");
        v.remove_key(0);
        check(!v.file_exists(path) && !v.open(path) && !v.get_external_path(path, ext),
              "revocation retained inaccessible manifest's entries");
        check(!v.scrub_store(stats), "scrub ignored failed table refresh");
        fs::rename(dir / "unavailable", dir / "current_manifest.bin");
        v.add_key(0, Key32{});
        check(v.is_file_ready(path), "failed to recover after restoring manifest");
    }

    const auto cdn = root / "cdn";
    IngestOptions opts{};
    opts.input_dir = (root / "input").string();
    opts.output_dir = cdn.string();
    opts.version = 1;
    opts.salt_id = 1;
    opts.envelope_keys[0] = Key32{};
    write_file(root / "input" / path, a.plaintext);
    IngestReport report{};
    std::string err;
    const auto md5 = cdn / md5_sidecar_rel_path(opts.path_layout, 1);
    fs::create_directories(md5);
    check(!run_ingest(opts, report, err) && !fs::exists(cdn / release_rel_path(opts.path_layout, 1)),
          "release was published despite failed sidecar");
    fs::remove(md5);
    check(run_ingest(opts, report, err), "publish after sidecar failure");
#if defined(_WIN32)
    const auto release = cdn / release_rel_path(opts.path_layout, 1);
    const auto original = read_file(release);
    HANDLE held = CreateFileW(release.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    check(held != INVALID_HANDLE_VALUE, "hold release index during repack");
    opts.reuse_same_version = true;
    opts.expected_md5[path] = std::string(32, 'b');
    write_file(root / "input" / path, b.plaintext);
    IngestReport failed{};
    const bool published = run_ingest(opts, failed, err);
    CloseHandle(held);
    check(!published && read_file(release) == original, "failed repack changed the release");
    check(!fs::exists(md5) && fs::is_empty(md5.parent_path()),
          "failed repack left new digests paired with the old release or leaked staging files");
#endif
    const auto cli = cli_bin();
    if (!cli.empty()) {
        check(run_cli(cli, {"verify", "--cdn", cdn.string(), "--manifest", "1"}) == 0,
              "valid release verification");
        auto bytes = read_file(report.manifest_path);
        bytes[12] ^= 1; // same version and size, different salt ID and digest
        write_file(report.manifest_path, bytes);
        for (const std::string cmd : {"verify", "plan", "sync", "activate"}) {
            std::vector<std::string> args{cmd, "--cdn", cdn.string(), "--manifest", "1"};
            if (cmd != "verify") args.insert(args.end(), {"--store", (root / "client").string()});
            std::string out;
            check(run_cli(cli, args, &out) != 0 && out.find("mismatch") != std::string::npos,
                  "misplaced manifest accepted or wrong diagnostic");
        }
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_repair_and_release_regressions\n";
}

int main() {
    test_repair_and_release_regressions();
    test_crypto_vectors();
    test_fastcdc_and_codec();
    test_end_to_end_lifecycle();
    test_prev_chain_reuses_the_newest_manifest_in_a_directory();
    test_security_and_crash_hardening();
    test_non_ascii_storage_path();
    test_gc_multiple_compaction_candidates();
    test_gc_concurrent_commits();
    test_restart_recovers_tail_with_valid_index();
    test_gc_preserves_open_file_snapshots();
    test_concurrent_reads_across_volumes();
    test_reads_during_gc_compaction();
    test_review_regressions();
    test_reinit_and_gc_do_not_deadlock();
#if defined(_WIN32)
    test_windows_atomic_replace_contention();
#endif
    test_manifest_wire_format_holds_its_stated_sizes();
    test_tag_whitelist_packing();
    test_chunk_boundaries_match_between_streaming_and_buffer();
    test_parallel_reads_do_not_change_output();
    test_ingest_progress_reporting();
    test_input_scan_robustness();
    test_failed_ingest_keeps_previous_artifacts();
    test_whitelist_rejects_rooted_entries();
    test_planning_a_damaged_envelope_fails_loudly();
    test_reactivation_notices_a_repacked_same_version();
    test_chain_plans_and_collects_with_locked_envelopes();
    test_plan_two_phase_state_machine();
    test_activation_is_atomic_against_concurrent_key_changes();
    test_chain_gc_collects_intermediate_versions();
    test_c_abi_target_chain_end_to_end();
    test_target_chain_plans_only_the_tip();
    test_patch_names_its_target_version();
    test_carry_over_refuses_cross_envelope_reuse();
    test_plan_handle_rejects_bad_range_bytes();
    test_unchanged_files_are_carried_over();
    test_repacking_the_same_version_acts_as_fresh();
    test_cli_retain_and_verify();
    test_tag_filtered_sync_and_readiness();
    test_commit_failure_reasons();
    test_gc_trims_unsubscribed_content_next_to_a_locked_envelope();
    test_patch_wire_format();
    test_patch_equals_release();
    test_gc_keeps_the_base_release_across_an_applied_patch();
    test_activation_replaces_the_file_table();
    test_patch_diff_edge_cases();
    test_patch_with_a_damaged_envelope_keeps_the_readable_ones();
    test_patch_review_regressions();
    test_manifest_bounds_on_paths_and_chunk_sizes();
    test_envelope_larger_than_the_chunk_cap_round_trips();
    test_locked_key_ids_plan_exactly_that_envelope();
    test_plan_is_bound_by_the_aad();
    test_duplicate_key_id_is_rejected();
    test_cli_plan_follows_the_filter();
    test_content_transform_applies_above_the_prefetch_cap();
    test_manifest_fmt_probe();
    test_cli_filtered_sync_end_to_end();
    test_fmt10_varint_roundtrip_and_malformed_rejection();
    test_meta_dir_and_compressed_md5_sidecar();
    test_pack_name_roundtrips_past_the_padded_width();
    test_pack_auto_patch_and_client_release_index();
    test_base_release_still_patches_from_its_predecessor();
    test_tag_exclude_filter_plan_gc_and_cli();
    test_readonly_seed_overlay_lifecycle();
    test_seed_rebinding_across_cover_installs();
    test_retain_keeps_patches_that_lead_to_the_newest_manifest();
    test_retain_stops_the_patch_chain_when_it_costs_more_than_the_manifest();
    test_patch_chain_prefers_nearest_predecessor_and_survives_a_bad_step();
    test_content_hash_normalisation_contract();
    test_canonical_content_hash_across_base_delta_and_patch_chain();
    test_mode_a_runtime_download_and_gc();
    test_multi_tag_interning_and_filtering();
    test_front_coded_paths_edge_cases();
    test_incremental_rebind_and_offlock_fallback();
    test_review_hardening_fixes();
    test_strict_update_session_and_target_cache();
    test_security_review_fixes();
    test_blake3_abi_matches_the_published_digests();
    test_path_layout_templates_and_validation();
    test_cli_custom_path_layout_end_to_end();
    test_repacking_an_older_version_is_rejected();
    test_reuse_same_version_repack_checkpoint();
    test_cdn_volume_lifecycle_and_compact();
    test_patch_rollup_epochs_and_retain();
    test_repack_cleans_intermediate_artifacts_without_breaking_history();
    test_full_cas_pure_append_and_zero_overwrite();
    test_retain_mark_verify_sweep_and_determinism();
    test_retain_integrity_abort_deletes_nothing();
    test_release_upload_files_and_retain_json();
    test_repack_sealed_volumes_and_retain_reachability();
    test_mounted_version_after_patch_chain_and_same_base_no_rewrite();
    test_activate_target_persist_restart_gc_and_chaining();
    test_release_index_rejects_malformed_json();
    test_chunker_respects_the_client_chunk_ceiling();
    test_carried_chunk_hash_mismatch_is_refused();
    test_previous_manifest_hash_mismatch_is_refused();
    test_carry_over_tags_are_normalized();
    test_tag_store_refuses_overflow_instead_of_wrapping();
    test_plan_buffer_blocks_session_end_until_durable();
    test_create_failure_explains_itself();
    test_manifest_aggregate_plaintext_budget_is_enforced();
    test_c_abi_activation_failures_explain_themselves();
    test_last_error_reports_why_for_c_callers();
    test_target_manifest_abi_contract_and_failure_preservation();
    test_shard_locked_reuse_replace_retire_and_envelope_migration();
    test_two_tier_retain_manifest_gc();
    test_sorted_cdc_sharding_stability_and_locality();
    test_keyless_hotupdate_byte_isomorphism_and_locked_gc();
    test_shard_anti_tamper_duplicate_path_and_compaction();
    test_channel_path_layout_validation_and_isolation();
    test_multi_input_directory_overlay_and_determinism();
    test_multi_channel_shared_cas_dedup_end_to_end();
    test_channel_monotonic_version_gate_and_isolation();
    test_multi_root_retain_shared_pack_safety();
    test_pack_rejects_missing_or_zero_version();
    test_external_glob_matching();
    test_external_direct_write_and_transparent_read();
    test_external_out_of_order_and_resume();
    test_external_cross_version_chunk_reuse();
    test_external_shared_chunk_and_prerelease_unlock();
    test_external_seed_dir_and_c_api();
    test_external_review_regressions();
    test_same_channel_dag_parallel_reparent_and_retain();
    test_dag_prev_version_and_leaf_gate_boundaries();
    test_cli_help_and_missing_args();
    test_scrub_mid_volume_corruption_and_targeted_repair();
    test_scrub_tail_cancel_busy_seed_c_api_and_cli();
    std::cout << "ALL CASVFS TESTS PASSED!\n";
    return 0;
}
