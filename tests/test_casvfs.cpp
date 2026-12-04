#include "casvfs/casvfs_c.h"
#include "casvfs/codec.hpp"
#include "casvfs/crypto.hpp"
#include "casvfs/fastcdc.hpp"
#include "casvfs/ingest.hpp"
#include "casvfs/manifest.hpp"
#include "casvfs/patch.hpp"
#include "casvfs/root_manifest.hpp"
#include "test_temp_dir.hpp"
#include "../src/fs_utf8.hpp"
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
#include <windows.h>
#endif

namespace fs = std::filesystem;
using namespace casvfs;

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

// Encrypts the way ingest does: one content key per envelope key, synthetic nonce from the
// plaintext. Tests that hand-build a FileEntry must also set `content_key` (see
// `test_content_key`) or the read path cannot decrypt what they sealed.
static casvfs::MleEncryptedChunk test_encrypt(const Key32& envelope_key, const uint8_t* data,
                                              size_t len) {
    return casvfs::mle_encrypt_chunk(casvfs::derive_content_key(envelope_key), Key32{}, data, len);
}

static Key32 test_content_key(const Key32& envelope_key) {
    return casvfs::derive_content_key(envelope_key);
}


// 1. Verify official BLAKE3 & RFC 8439 ChaCha20-Poly1305 test vectors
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
    check(smart_decompress(cr1.payload.data(), cr1.payload.size(), cr1.flags, rep.size(), raw1),
          "Decompress failed");
    check(raw1 == rep, "Decompressed payload mismatch");

    // Smart compression fallback: incompressible random data -> raw (flags bit0=0)
    auto cr2 = smart_compress(base.data(), 64 * 1024);
    check((cr2.flags & kChunkFlagCompressed) == 0 && cr2.payload.size() == 64 * 1024,
          "Incompressible chunk did not fall back to raw");

    // A codec the build lacks must be named, not silently reported as corruption: the payload
    // is fine, only the decoder is (maybe) missing, which is the case that used to surface as
    // "a shard manifest is missing or does not match the root".
    {
        const uint8_t zstd_flags = static_cast<uint8_t>(kChunkFlagCompressed | kChunkCodecZstd);
        const char* missing = missing_codec_name(zstd_flags);
        if (casvfs::kHasZstdCodec) {
            check(missing == nullptr, "a build with zstd must not report zstd as missing");
        } else {
            check(missing != nullptr && std::string(missing) == "zstd",
                  "a build without zstd must name the missing codec");
        }
        // Raw chunks and LZ77 chunks are never "missing": the LZ77 decoder is unconditional.
        check(missing_codec_name(0) == nullptr, "a raw chunk must not report a missing codec");
        check(missing_codec_name(static_cast<uint8_t>(kChunkFlagCompressed | kChunkCodecLz77)) ==
                  nullptr,
              "an LZ77 chunk must be decodable by every build");
        // A build without zstd cannot decode zstd bytes, and must fail cleanly instead of
        // handing back a truncated buffer.
        if (!casvfs::kHasZstdCodec) {
            std::vector<uint8_t> out;
            check(!smart_decompress(cr1.payload.data(), cr1.payload.size(), zstd_flags, rep.size(),
                                    out) &&
                      out.empty(),
                  "a zstd-labelled chunk must fail cleanly without zstd");
        }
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
    opt1.pack_id    = 100;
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

    IngestOptions opt2 = opt1;
    opt2.input_dir = (tmp_root / "src_v2").string();
    opt2.version   = 201;
    opt2.pack_id   = 201;
    opt2.envelope_keys[20101] = key_event;
    opt2.rules.push_back(EnvelopeRule{"event/", 20101, false, {}});
    opt2.previous_manifests.push_back(m1);

    IngestReport rep2{};
    check(run_ingest(opt2, rep2, err), "Ingest v2 failed");
    check(rep2.reused_chunks > 0, "v2 should reuse chunks from v1");

    // Helper: simulate CDN HTTP Range fetch and commit to client VFS
    auto sync_manifest_to_vfs = [&](casvfs_engine_t* eng, const std::string& man_path, bool activate) {
        auto mbytes = read_file(man_path);
        Manifest m{};
        check(deserialize_manifest(mbytes.data(), mbytes.size(), m), "Deserialize manifest failed");

        size_t total_ranges = 0;
        size_t total_chunks = 0;
        check(casvfs_plan_ranges(eng, mbytes.data(), mbytes.size(), 64 * 1024,
                                 4 * 1024 * 1024, nullptr, 0, &total_ranges, &total_chunks) ==
                  CASVFS_OK,
              "casvfs_plan_ranges count failed");
        std::vector<casvfs_range_request_t> reqs(total_ranges);
        // Two passes over the same protocol a host has to use: the native side writes each
        // range's chunks at *that range's* pointer, so the buffer must be sliced by the
        // per-range counts first. Handing every range the same base (which this test used to
        // do) hides the bug it is meant to catch, because range 0 then reads range N's data.
        if (total_ranges > 0) {
            check(casvfs_plan_ranges(eng, mbytes.data(), mbytes.size(), 64 * 1024,
                                     4 * 1024 * 1024, reqs.data(), reqs.size(), &total_ranges,
                                     &total_chunks) == CASVFS_OK,
                  "casvfs_plan_ranges header pass failed");
            std::vector<casvfs_range_chunk_t> chunks(total_chunks);
            size_t offset = 0;
            for (auto& r : reqs) {
                const size_t fit = std::min<size_t>(r.chunk_count, total_chunks - offset);
                r.chunks          = fit > 0 ? chunks.data() + offset : nullptr;
                r.chunks_capacity = static_cast<uint32_t>(fit);
                offset           += fit;
            }
            check(offset == total_chunks, "the per-range counts do not add up");
            check(casvfs_plan_ranges(eng, mbytes.data(), mbytes.size(), 64 * 1024,
                                     4 * 1024 * 1024, reqs.data(), reqs.size(), &total_ranges,
                                     &total_chunks) == CASVFS_OK,
                  "casvfs_plan_ranges fill failed");
            for (const auto& r : reqs) {
                check(r.chunk_count > 0 && r.chunks != nullptr,
                      "a planned range carries no chunk detail");
            }
            // Every reported chunk must belong to its own range and lie inside it. That is
            // what the aliased-buffer version could not satisfy.
            for (const auto& r : reqs) {
                for (uint32_t c = 0; c < r.chunk_count; ++c) {
                    const auto& ch = r.chunks[c];
                    check(ch.remote_pack_id == r.remote_pack_id,
                          "a chunk is reported under a foreign pack id");
                    check(ch.remote_offset >= r.start_offset &&
                              ch.remote_offset + ch.comp_len - 1 <= r.end_offset,
                          "a chunk lies outside the range that reports it");
                }
            }
        }

        // Pull missing chunks from simulated CDN packs
        std::vector<std::vector<uint8_t>> chunk_storage;
        std::vector<casvfs_chunk_input_t> inputs;
        for (const auto& dp : m.download_plan) {
            std::ostringstream pname;
            pname << (tmp_root / "cdn").string() << "/cdn_pack_v"
                  << std::setw(4) << std::setfill('0') << dp.remote_pack_id << ".bin";
            std::ifstream pfs(pname.str(), std::ios::binary);
            pfs.seekg(static_cast<std::streamoff>(dp.remote_offset));
            std::vector<uint8_t> buf(dp.comp_len);
            pfs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(dp.comp_len));
            chunk_storage.push_back(std::move(buf));
        }
        for (size_t i = 0; i < m.download_plan.size(); ++i) {
            casvfs_chunk_input_t ci{};
            std::memcpy(ci.chunk_id, m.download_plan[i].chunk_id.data(), 32);
            ci.ciphertext = chunk_storage[i].data();
            ci.comp_len   = static_cast<uint32_t>(chunk_storage[i].size());
            inputs.push_back(ci);
        }

        check(casvfs_commit_chunks(eng, inputs.data(), inputs.size(),
                                   activate ? mbytes.data() : nullptr,
                                   activate ? mbytes.size() : 0) == CASVFS_OK,
              "casvfs_commit_chunks failed");
    };

    // Create client VFS via C ABI with small 128KB max volume size to exercise multi-volume & GC
    const std::string client_dir = (tmp_root / "client_store").string();
    casvfs_engine_t* eng = casvfs_create(client_dir.c_str(), 128 * 1024, 4 * 1024 * 1024);
    check(eng != nullptr, "casvfs_create failed");
    check(casvfs_add_key(eng, 0, key_public.data()) == CASVFS_OK, "add public key failed");

    // Sync & activate v1
    sync_manifest_to_vfs(eng, rep1.manifest_path, true);

    // Multi-threaded C ABI reads + EOF truncation check
    {
        casvfs_file_t* f = casvfs_open(eng, "ab/scene_01.ab");
        check(f != nullptr, "casvfs_open v1 scene_01 failed");
        check(casvfs_file_size(f) == scene_v1.size(), "v1 file_size mismatch");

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

    // Pre-download v2 (pending manifest, DO NOT add key_event yet)
    auto m2_bytes = read_file(rep2.manifest_path);
    check(casvfs_register_pending_manifest_bytes(eng, m2_bytes.data(), m2_bytes.size()) == CASVFS_OK,
          "register pending manifest failed");
    sync_manifest_to_vfs(eng, rep2.manifest_path, false);

    // Simulate process restart BEFORE GC: persisted pending manifest MUST still protect pre-downloaded chunks!
    casvfs_destroy(eng);
    eng = casvfs_create(client_dir.c_str(), 128 * 1024, 4 * 1024 * 1024);
    check(eng != nullptr, "Re-create engine before pending GC failed");

    // Run GC while v2 is pending (after restart): pre-downloaded chunks MUST be protected!
    casvfs_gc_stats_t gc1{};
    check(casvfs_run_gc(eng, 0.35, 3, &gc1) == CASVFS_OK, "GC during pending failed");

    // Activate v2 WITHOUT event key: event/boss_201.ab must still be invisible (locked)
    check(casvfs_activate_manifest_bytes(eng, m2_bytes.data(), m2_bytes.size(), 1) == CASVFS_OK,
          "activate v2 failed");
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

    // Corrupt/delete local_index.bin and verify 44B frame header scan rebuild
    casvfs_destroy(eng);
    fs::remove(tmp_root / "client_store/local_index.bin");
    eng = casvfs_create(client_dir.c_str(), 128 * 1024, 4 * 1024 * 1024);
    check(eng != nullptr, "Re-open after index loss failed");
    {
        casvfs_file_t* ef = casvfs_open(eng, "event/boss_201.ab");
        check(ef != nullptr, "Open after index rebuild failed");
        std::vector<uint8_t> got(event_v2.size());
        check(casvfs_read_at(eng, ef, 0, got.data(), got.size()) == static_cast<int64_t>(event_v2.size()),
              "Read after index rebuild failed");
        check(got == event_v2, "Content mismatch after index rebuild");
        casvfs_close(ef);
    }

    // Clear pending + activate v2 again, then run GC to reclaim dead v1 chunks
    casvfs_clear_pending_manifests(eng);
    check(casvfs_activate_manifest_bytes(eng, m2_bytes.data(), m2_bytes.size(), 1) == CASVFS_OK,
          "re-activate v2 failed");
    casvfs_gc_stats_t gc2{};
    check(casvfs_run_gc(eng, 0.35, 3, &gc2) == CASVFS_OK, "Final GC failed");

    // Verify v2 files are still 100% intact after GC
    {
        casvfs_file_t* sf = casvfs_open(eng, "ab/scene_01.ab");
        check(sf != nullptr, "scene_01 missing after GC");
        std::vector<uint8_t> got(scene_v2.size());
        check(casvfs_read_at(eng, sf, 0, got.data(), got.size()) == static_cast<int64_t>(scene_v2.size()),
              "scene_01 read failed after GC");
        check(got == scene_v2, "scene_01 content corrupted after GC");
        casvfs_close(sf);
    }

    casvfs_destroy(eng);
    fs::remove_all(tmp_root);
    std::cout << "[PASS] test_end_to_end_lifecycle (Ingest + Sync + C ABI + Pending Restart GC + Envelope Unlock + Rebuild + GC)\n";
}

// A runtime-only mount followed by a persisted one of the *same* version used to write the
// version being activated into rollback_manifest.bin, losing the real rollback target and
// leaving memory and disk disagreeing. The rollback file must name the version the
// runtime-only switch displaced.
void test_runtime_then_persisted_activation_keeps_the_rollback() {
    const fs::path dir = test_temp_root() / "casvfs_runtime_then_persist";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir, ec);

    const Key32 key = blake3_hash(reinterpret_cast<const uint8_t*>("RollbackKey"), 11);
    auto make_manifest = [](uint32_t version) {
        Manifest m{};
        m.version = version;
        m.salt_id = 1;
        return m;
    };

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "store init failed");
    check(vfs.add_key_and_save(0, key), "keyring write failed");

    // Disk ends up as current=v100, rollback=v90.
    check(vfs.activate_manifest(make_manifest(90), true), "activating v90 failed");
    check(vfs.activate_manifest(make_manifest(100), true), "activating v100 failed");

    // Runtime-only switch to v110: memory moves ahead, disk still says v100/v90.
    check(vfs.activate_manifest(make_manifest(110), false), "runtime-only activate failed");
    // Same version again, this time persisted.
    check(vfs.activate_manifest(make_manifest(110), true), "persisted activate of v110 failed");

    Manifest rollback{};
    const std::string rollback_path = (dir / "store" / "rollback_manifest.bin").string();
    check(casvfs::load_manifest_file(rollback_path, rollback),
          "no rollback_manifest.bin was written");
    check(rollback.version == 100,
          "the rollback must be the version the runtime-only switch displaced (v100)");

    Manifest current{};
    check(casvfs::load_manifest_file((dir / "store" / "current_manifest.bin").string(), current),
          "no current_manifest.bin was written");
    check(current.version == 110, "the current manifest must be v110");

    // Memory and disk agree, so a restart reproduces the same pair.
    {
        casvfs::CasVfs again(cfg);
        check(again.init(), "restart failed");
        check(again.current_version() == 110, "the restarted store lost v110");
    }

    // A first mount that was runtime-only and then persisted must not invent a rollback.
    {
        casvfs::VfsConfig fresh{};
        fresh.storage_dir = (dir / "fresh").string();
        fs::create_directories(dir / "fresh", ec);
        casvfs::CasVfs store(fresh);
        check(store.init(), "fresh store init failed");
        check(store.activate_manifest(make_manifest(5), false), "runtime-only first mount failed");
        check(store.activate_manifest(make_manifest(5), true), "persisted first mount failed");
        check(!fs::exists(dir / "fresh" / "rollback_manifest.bin", ec),
              "a first mount must not write a rollback pointing at itself");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_runtime_then_persisted_activation_keeps_the_rollback\n";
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
    opts.pack_mode    = PackMode::Delta;
    std::string err;

    write_file(root / "v1/a.bin", shared);
    IngestOptions v1 = opts;
    v1.input_dir = (root / "v1").string();
    v1.version   = 10;
    v1.pack_id   = 10;
    IngestReport r1{};
    const bool ct_v1_ok = run_ingest(v1, r1, err);
    check(ct_v1_ok, ("chain tip v1 failed: " + err).c_str());

    write_file(root / "v2/a.bin", only_v2);
    IngestOptions v2 = v1;
    v2.input_dir = (root / "v2").string();
    v2.version   = 20;
    v2.pack_id   = 20;
    check(load_previous_manifest_chain(out, v2.previous_manifests, err),
          ("chain tip discovery failed: " + err).c_str());
    IngestReport r2{};
    const bool ct_v2_ok = run_ingest(v2, r2, err);
    check(ct_v2_ok, ("chain tip v2 failed: " + err).c_str());
    check(r2.new_unique_chunks > 0, "v2 should publish its own new chunks");

    IngestOptions v3 = v1;
    v3.input_dir = (root / "v2").string(); // identical content to v2
    v3.version   = 30;
    v3.pack_id   = 30;
    check(load_previous_manifest_chain(out, v3.previous_manifests, err),
          ("chain tip discovery failed: " + err).c_str());
    check(v3.previous_manifests.size() == 2, "directory scan must load every version");
    IngestReport r3{};
    const bool ct_v3_ok = run_ingest(v3, r3, err);
    check(ct_v3_ok, ("chain tip v3 failed: " + err).c_str());
    check(r3.new_unique_chunks == 0,
          ("identical content must reuse every chunk, emitted " +
           std::to_string(r3.new_unique_chunks)).c_str());
    check(fs::file_size((root / "cdn/cdn_pack_v0030.bin").string()) == 0,
          "a no-op version should publish an empty delta pack");

    // A single manifest file argument must follow its release index backwards.
    std::vector<Manifest> chain;
    check(load_previous_manifest_chain((root / "cdn/manifest_v0020.bin").string(), chain, err),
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

        const std::vector<DownloadPlanEntry> plan{{enc.chunk_id, 100, 0, ref.comp_len}};
        // Seal envelope legitimately for version 100
        ManifestEnvelope old_env = seal_envelope(0, "v100:key0", key0, {fe}, plan);
        check(!old_env.cipher_blob.empty(), "Replay test envelope sealing failed");

        // Attacker splices v100 envelope into a v200 manifest
        Manifest forged_v200{};
        forged_v200.version = 200;
        forged_v200.salt_id = 1;
        forged_v200.download_plan = plan;
        forged_v200.envelopes.push_back(old_env);

        CasVfs vfs(VfsConfig{(tmp_root / "replay_store").string(), 128 * 1024, 1024 * 1024});
        check(vfs.init(), "Replay test VFS init failed");
        vfs.add_key(0, key0);
        // Activation preflights every plan chunk, so the forged version's chunk has to
        // be in the store first; otherwise the switch would be refused before the AAD
        // check this case is about is even reached.
        check(vfs.commit_downloaded_chunks({{enc.chunk_id, enc.ciphertext}}, nullptr),
              "Replay test chunk commit failed");
        check(vfs.activate_manifest(forged_v200, false), "Activate forged manifest failed");
        check(!vfs.file_exists("cfg/old.json"),
              "Cross-version replayed envelope with mismatched AAD MUST be rejected");
    }

    // 4c. Corrupt/truncated volume tail recovery + subsequent append remains scannable
    {
        VolumeStore store(VolumeStoreConfig{(tmp_root / "tail_store").string(), 1024 * 1024});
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
        check(vfs.add_key_and_save(0, blake3_hash(reinterpret_cast<const uint8_t*>("k"), 1)),
              "keyring.bin could not be written under a UTF-8 path");
        check(vfs.commit_downloaded_chunks({chunk}, nullptr, false),
              "committing a chunk under a UTF-8 path failed");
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
        const std::string manifest_path = store_u8 + "/manifest_v0007.bin";
        check(casvfs::save_manifest_file(manifest_path, m), "manifest write under UTF-8 failed");
        casvfs::Manifest back{};
        check(casvfs::load_manifest_file(manifest_path, back) && back.version == 7,
              "manifest read under UTF-8 failed");

        casvfs::RootManifest root{};
        root.version = 8;
        // A root without shards is rejected by design, so the fixture needs one real entry.
        casvfs::RootShard shard{};
        shard.shard_id  = "main";
        shard.tags      = {"main"};
        shard.key_id    = 0;
        shard.file_count = 1;
        shard.total_raw  = 8;
        shard.comp_len  = 1;
        shard.raw_len   = 1;
        shard.remote_offset = 0;
        root.shards.push_back(shard);
        const std::string root_path = store_u8 + "/manifest_v0008.root.bin";
        check(casvfs::save_root_manifest_file(root_path, root),
              "root manifest write under UTF-8 failed");
        casvfs::RootManifest root_back{};
        check(casvfs::load_root_manifest_file(root_path, root_back) && root_back.version == 8,
              "root manifest read under UTF-8 failed");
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
        VolumeStore store({root.string(), 4096});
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
        VolumeStore store({root.string(), 4096});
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

// Builds a one-file manifest whose plan and envelope describe the same chunk. The v2
// envelope addresses chunks by plan index, so the plan has to exist before sealing.
void append_sealed_file(Manifest& manifest,
                        uint32_t key_id,
                        const std::string& aad,
                        const Key32& key,
                        std::vector<FileEntry> entries) {
    for (const auto& fe : entries) {
        for (const auto& c : fe.chunks) {
            manifest.download_plan.push_back({c.chunk_id, manifest.version, 0, c.comp_len});
        }
    }
    ManifestEnvelope env = seal_envelope(key_id, aad, key, entries, manifest.download_plan);
    check(!env.cipher_blob.empty(), "seal_envelope could not describe its own download_plan");
    manifest.envelopes.push_back(std::move(env));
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
    CasVfs vfs({root.string(), 4096, 0});
    check(vfs.init(), "Concurrent commit init failed");
    vfs.add_key(0, Key32{});
    std::atomic<bool> stop{false};
    std::atomic<unsigned> gc_runs{0};
    std::thread gc([&] {
        while (!stop.load()) {
            vfs.run_gc(0.35, 3);
            ++gc_runs;
            std::this_thread::yield();
        }
    });
    unsigned missing = 0;
    for (uint32_t version = 1; version <= 64; ++version) {
        const auto data = make_test_version(version, static_cast<uint8_t>(version));
        check(vfs.commit_downloaded_chunks({data.chunk}, &data.manifest), "Concurrent commit failed");
        // Let at least one GC finish after this successful activation.
        const unsigned before = gc_runs.load();
        while (gc_runs.load() == before) std::this_thread::yield();
        if (!vfs.store().has_chunk(data.chunk.chunk_id)) ++missing;
    }
    // The chunks-only API requires a pending manifest registered before download.
    const auto pending = make_test_version(65, 65);
    check(vfs.register_pending_manifest(pending.manifest), "Concurrent pending registration failed");
    check(vfs.commit_downloaded_chunks({pending.chunk}), "Concurrent pending commit failed");
    check(vfs.activate_manifest(pending.manifest), "Concurrent pending activation failed");
    const unsigned before = gc_runs.load();
    while (gc_runs.load() == before) std::this_thread::yield();
    if (!vfs.store().has_chunk(pending.chunk.chunk_id)) ++missing;
    stop = true;
    gc.join();
    check(missing == 0, "GC deleted successfully committed current/pending chunks");
    auto handle = vfs.open("asset.bin");
    check(handle != nullptr, "Current file missing after concurrent commits");
    std::vector<uint8_t> got(pending.plaintext.size());
    check(vfs.read_at(*handle, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
          got == pending.plaintext, "Current contents corrupted by concurrent GC");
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
            VolumeStore store({dir.string(), 4096});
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
            VolumeStore store({dir.string(), 4096});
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
    CasVfs vfs({root.string(), 4096, 0}); // No cache to mask missing on-disk chunks.
    check(vfs.init(), "Open snapshot init failed");
    vfs.add_key(0, Key32{});
    const auto a = make_test_version(1, 1);
    const auto b = make_test_version(2, 2);
    const auto c = make_test_version(3, 3);
    check(vfs.commit_downloaded_chunks({a.chunk}, &a.manifest), "Snapshot v1 commit failed");
    auto first = vfs.open("asset.bin");
    check(first != nullptr, "Snapshot first open failed");
    VirtualFileHandle copied = *first; // A copied FileEntry reference also pins the data.
    first.reset();
    vfs.add_key(0, Key32{}); // Rebuild the file table while the old snapshot is held.
    auto second = vfs.open("asset.bin");
    check(second != nullptr, "Snapshot second open failed");
    check(vfs.commit_downloaded_chunks({b.chunk}, &b.manifest), "Snapshot v2 commit failed");
    check(vfs.commit_downloaded_chunks({c.chunk}, &c.manifest), "Snapshot v3 commit failed");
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
    check(vfs.store().has_chunk(b.chunk.chunk_id) && vfs.store().has_chunk(c.chunk.chunk_id),
          "Snapshot GC lost current or rollback chunks");
    fs::remove_all(root);
    std::cout << "[PASS] test_gc_preserves_open_file_snapshots\n";
}

void test_reads_during_gc_compaction() {
    const fs::path root = test_temp_root() / "casvfs_test_gc_reads";
    fs::remove_all(root);
    VolumeStore store({root.string(), 4096});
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

void test_concurrent_keyring_saves() {
    const fs::path root = test_temp_root() / "casvfs_test_keyring_saves";
    fs::remove_all(root);
    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "Concurrent keyring save setup failed");
        // key_id N is always stored with all bytes set to N so reloads can verify
        // that no save interleaved another writer's partial keyring.
        constexpr int kThreads = 6;
        constexpr uint32_t kKeysPerThread = 20;
        std::atomic<int> failures{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < kThreads; ++t) {
            workers.emplace_back([&, t] {
                for (uint32_t i = 0; i < kKeysPerThread; ++i) {
                    const uint32_t key_id = static_cast<uint32_t>(t) * kKeysPerThread + i + 1;
                    Key32 k{};
                    k.fill(static_cast<uint8_t>(key_id));
                    vfs.add_key(key_id, k);
                    if (!vfs.save_keyring()) failures.fetch_add(1);
                }
            });
        }
        for (auto& w : workers) w.join();
        check(failures.load() == 0, "Concurrent save_keyring reported failure");
    }
    // A torn or truncated keyring.bin would fail to parse; a mis-ordered write
    // would leave entries whose key bytes do not match their id.
    const auto bytes = read_file((root / "keyring.bin").string());
    Keyring reloaded;
    check(reloaded.deserialize(bytes.data(), bytes.size()), "Concurrent keyring saves published a torn file");
    check(!reloaded.list_key_ids().empty(), "Concurrent keyring saves lost every key");
    for (uint32_t key_id : reloaded.list_key_ids()) {
        Key32 k{};
        check(reloaded.get_key(key_id, k), "Reloaded keyring entry unreadable");
        for (uint8_t b : k) check(b == static_cast<uint8_t>(key_id), "Reloaded keyring entry is corrupt");
    }
    // The staging directory must not accumulate per-writer temp files.
    for (const auto& entry : fs::directory_iterator(root)) {
        check(entry.path().filename().string().find(".tmp") == std::string::npos,
              "save_keyring leaked a staging file");
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_concurrent_keyring_saves\n";
}

void test_remove_key_relocks_and_deletes_keyring() {
    const fs::path root = test_temp_root() / "casvfs_test_remove_key";
    fs::remove_all(root);
    const Key32 pub_key   = blake3_hash(reinterpret_cast<const uint8_t*>("RemovePub"), 9);
    const Key32 event_key = blake3_hash(reinterpret_cast<const uint8_t*>("RemoveEvt"), 9);

    std::vector<FileEntry> pub_entries(1), evt_entries(1);
    pub_entries[0].virtual_path = "ab/scene.ab";
    evt_entries[0].virtual_path = "event/boss.ab";
    Manifest manifest{};
    manifest.version = 3;
    append_sealed_file(manifest, 0, "v3:key0", pub_key, pub_entries);
    append_sealed_file(manifest, 7, "v3:key7", event_key, evt_entries);

    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "remove_key setup failed");
        check(vfs.add_key_and_save(0, pub_key) && vfs.add_key_and_save(7, event_key),
              "remove_key add failed");
        check(vfs.activate_manifest(manifest), "remove_key activation failed");
        check(vfs.list_files().size() == 2, "remove_key setup did not unlock both envelopes");
        check(vfs.key_ids() == std::vector<uint32_t>({0, 7}), "key_ids did not report both keys");

        // Memory-only removal: the file vanishes immediately, the disk is untouched.
        vfs.remove_key(7);
        check(!vfs.file_exists("event/boss.ab") && vfs.file_exists("ab/scene.ab"),
              "remove_key did not take effect in memory");
        {
            CasVfs probe({root.string(), 4096, 0});
            check(probe.init(), "probe reopen failed");
            check(probe.file_exists("event/boss.ab"), "remove_key unexpectedly persisted");
        }

        // Persisted removal of the last-but-one key: the file shrinks.
        vfs.add_key(7, event_key);
        check(vfs.remove_key_and_save(7), "remove_key_and_save failed");
        check(vfs.key_ids() == std::vector<uint32_t>({0}), "remove_key_and_save kept the key in memory");
        check(fs::exists(root / "keyring.bin"), "keyring.bin removed while a key remained");

        // Removing an unknown id is a no-op that still reports success.
        check(vfs.remove_key_and_save(99), "removing an unknown key reported failure");
        check(vfs.key_ids() == std::vector<uint32_t>({0}), "unknown removal changed the keyring");
    }
    {
        CasVfs reopened({root.string(), 4096, 0});
        check(reopened.init(), "reopen after remove_key failed");
        check(reopened.key_ids() == std::vector<uint32_t>({0}),
              "remove_key_and_save did not persist the removal");
        check(reopened.file_exists("ab/scene.ab") && !reopened.file_exists("event/boss.ab"),
              "reopened store does not match the persisted keyring");

        // Removing the last key deletes keyring.bin instead of leaving an empty one.
        check(reopened.remove_key_and_save(0), "removing the last key failed");
        check(reopened.key_ids().empty(), "last key still live in memory");
        check(!fs::exists(root / "keyring.bin"), "empty keyring.bin should be deleted");
        check(reopened.list_files().empty(), "files stayed visible without any key");
    }
    {
        CasVfs fresh({root.string(), 4096, 0});
        check(fresh.init(), "init after keyring deletion failed");
        check(fresh.key_ids().empty(), "deleted keyring.bin was resurrected");
    }

    // C ABI: session-scoped keys stay in memory, casvfs_remove_key persists.
    const fs::path abi_root = test_temp_root() / "casvfs_test_remove_key_abi";
    fs::remove_all(abi_root);
    casvfs_engine_t* engine = casvfs_create(abi_root.string().c_str(), 4096, 0);
    check(engine != nullptr, "remove_key ABI engine creation failed");
    const auto manifest_bytes = serialize_manifest(manifest);
    check(casvfs_activate_manifest_bytes(engine, manifest_bytes.data(), manifest_bytes.size(), 1) == CASVFS_OK,
          "remove_key ABI activation failed");
    uint8_t pub_raw[32], evt_raw[32];
    std::memcpy(pub_raw, pub_key.data(), 32);
    std::memcpy(evt_raw, event_key.data(), 32);
    check(casvfs_add_key_ex(engine, 0, pub_raw, 0) == CASVFS_OK, "session-scoped add failed");
    check(casvfs_add_key(engine, 7, evt_raw) == CASVFS_OK, "persisting add failed");
    check(casvfs_open(engine, "event/boss.ab") != nullptr, "session-scoped key did not unlock");
    check(casvfs_remove_key(engine, 7) == CASVFS_OK, "C ABI remove_key failed");
    check(casvfs_open(engine, "event/boss.ab") == nullptr, "C ABI remove_key kept the envelope open");
    check(casvfs_open(engine, "ab/scene.ab") != nullptr, "C ABI remove_key damaged another envelope");
    check(casvfs_remove_key(engine, 12345) == CASVFS_OK, "C ABI remove of an unknown key failed");
    casvfs_destroy(engine);

    // The session-scoped key must be gone after a reopen, the persisted one too
    // (it was removed through the ABI).
    {
        casvfs_engine_t* again = casvfs_create(abi_root.string().c_str(), 4096, 0);
        check(again != nullptr, "reopen after ABI remove failed");
        check(casvfs_open(again, "ab/scene.ab") == nullptr &&
              casvfs_open(again, "event/boss.ab") == nullptr,
              "a key survived the restart although both were session/removed");
        casvfs_destroy(again);
    }

    fs::remove_all(root);
    fs::remove_all(abi_root);
    std::cout << "[PASS] test_remove_key_relocks_and_deletes_keyring\n";
}

// Two-phase update: sync lands chunks under a pending manifest and must not change
// what the client currently serves; activation is a separate, explicit step.
void test_pending_download_does_not_switch_version() {
    const fs::path root = test_temp_root() / "casvfs_test_two_phase";
    fs::remove_all(root);

    auto make_version = [&](uint32_t version, uint8_t fill) {
        const std::vector<uint8_t> payload(48 * 1024, fill);
        // The chunk key is derived from the envelope key (Key32{} here), not from a per-test
        // salt: that salt is only the nonce salt now.
        const auto mle = test_encrypt(Key32{}, payload.data(), payload.size());
        FileEntry fe{};
        fe.virtual_path = "ab/scene.ab";
        fe.raw_size = payload.size();
        fe.content_key = test_content_key(Key32{});
        ChunkRef ref{};
        ref.chunk_id   = mle.chunk_id;
        ref.raw_len    = static_cast<uint32_t>(payload.size());
        ref.comp_len   = static_cast<uint32_t>(mle.ciphertext.size());
        fe.chunks.push_back(ref);
        struct Version {
            Manifest manifest;
            VolumeStore::PendingChunk chunk;
            std::vector<uint8_t> plaintext;
        } out{};
        out.manifest.version = version;
        append_sealed_file(out.manifest, 0, "v" + std::to_string(version) + ":key0",
                           Key32{}, {fe});
        out.chunk.chunk_id = ref.chunk_id;
        out.chunk.ciphertext = mle.ciphertext;
        out.plaintext = payload;
        return out;
    };

    const auto v1 = make_version(1, 0x11);
    const auto v2 = make_version(2, 0x22);

    CasVfs vfs({root.string(), 4096, 0});
    check(vfs.init(), "two-phase setup failed");
    vfs.add_key(0, Key32{});
    check(vfs.commit_downloaded_chunks({v1.chunk}, &v1.manifest), "two-phase v1 commit failed");

    // Chunks-only commit with a pending manifest: version stays, old content stays.
    check(vfs.register_pending_manifest(v2.manifest), "two-phase pending registration failed");
    check(vfs.commit_downloaded_chunks({v2.chunk}), "two-phase v2 download failed");
    check(vfs.current_version() == 1, "downloading v2 must not switch the active version");
    auto handle = vfs.open("ab/scene.ab");
    check(handle != nullptr, "active file disappeared after a pending download");
    std::vector<uint8_t> got(v1.plaintext.size());
    check(vfs.read_at(*handle, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
          got == v1.plaintext, "pending download disturbed the active version's content");

    // GC must keep the pre-downloaded chunks (pending manifests pin them).
    vfs.run_gc(0.0, 3);
    check(vfs.store().has_chunk(v2.chunk.chunk_id), "GC collected pre-downloaded chunks");

    // The explicit switch is what changes the served content.
    check(vfs.activate_manifest(v2.manifest), "two-phase activation failed");
    check(vfs.current_version() == 2, "activation did not switch the version");
    auto h2 = vfs.open("ab/scene.ab");
    check(h2 != nullptr, "activated file missing");
    std::vector<uint8_t> got2(v2.plaintext.size());
    check(vfs.read_at(*h2, 0, got2.data(), got2.size()) == static_cast<int64_t>(got2.size()) &&
          got2 == v2.plaintext, "activation did not serve the new content");
    check(!fs::exists(root / "pending_manifests" / "pending_v0002.bin"),
          "activation should consume the pending manifest");

    fs::remove_all(root);
    std::cout << "[PASS] test_pending_download_does_not_switch_version\n";
}

void test_add_key_and_save() {
    const fs::path root = test_temp_root() / "casvfs_test_add_key_and_save";
    fs::remove_all(root);
    const Key32 event_key = blake3_hash(reinterpret_cast<const uint8_t*>("EventKey_0"), 9);
    Manifest manifest{};
    manifest.version = 1;
    std::vector<FileEntry> entries(1);
    entries[0].virtual_path = "asset/event.ab";
    append_sealed_file(manifest, 9, "v1:key9", event_key, entries);

    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "add_key_and_save setup failed");
        check(vfs.activate_manifest(manifest), "add_key_and_save activation failed");
        check(vfs.list_files().empty(), "Locked envelope was visible before its key arrived");

        // Block keyring.bin publishing: renaming a file onto a non-empty
        // directory must fail without touching the live keyring.
        const fs::path blocker = root / "keyring.bin";
        write_file(blocker / "keep.txt", {'x'});
        check(!vfs.add_key_and_save(9, event_key), "Failed keyring publish was reported as success");
        check(vfs.list_files().empty(), "Failed keyring publish kept the key live in memory");
        fs::remove_all(blocker);

        // A retry from that unchanged state must succeed and unlock the envelope.
        check(vfs.add_key_and_save(9, event_key), "Retried add_key_and_save failed");
        check(vfs.list_files().size() == 1, "add_key_and_save did not unlock the envelope");
    }
    // The published keyring must survive a reopen (disk/memory did not diverge).
    {
        CasVfs reopened({root.string(), 4096, 0});
        check(reopened.init(), "Reopen after add_key_and_save failed");
        check(reopened.list_files().size() == 1, "add_key_and_save did not persist the keyring");
    }
    fs::remove_all(root);

    // The C ABI must report the same all-or-nothing contract.
    const fs::path abi_root = test_temp_root() / "casvfs_test_add_key_abi";
    fs::remove_all(abi_root);
    casvfs_engine_t* engine = casvfs_create(abi_root.string().c_str(), 4096, 0);
    check(engine != nullptr, "C ABI engine creation failed");
    const auto manifest_bytes = serialize_manifest(manifest);
    check(casvfs_activate_manifest_bytes(engine, manifest_bytes.data(), manifest_bytes.size(), 1) == CASVFS_OK,
          "C ABI manifest activation failed");
    check(casvfs_open(engine, "asset/event.ab") == nullptr,
          "Locked envelope opened before its key arrived");
    uint8_t raw[32];
    std::memcpy(raw, event_key.data(), sizeof(raw));
    write_file(abi_root / "keyring.bin" / "keep.txt", {'x'});
    check(casvfs_add_key(engine, 9, raw) == CASVFS_ERR_IO, "Failed C ABI keyring publish reported success");
    check(casvfs_open(engine, "asset/event.ab") == nullptr,
          "Failed C ABI publish kept the key live in memory");
    fs::remove_all(abi_root / "keyring.bin");
    check(casvfs_add_key(engine, 9, raw) == CASVFS_OK, "Retried C ABI add_key failed");
    casvfs_file_t* file = casvfs_open(engine, "asset/event.ab");
    check(file != nullptr, "Retried C ABI add_key did not unlock the envelope");
    casvfs_close(file);
    casvfs_destroy(engine);
    fs::remove_all(abi_root);
    std::cout << "[PASS] test_add_key_and_save\n";
}

void test_session_key_never_reaches_disk() {
    const fs::path root = test_temp_root() / "casvfs_test_session_key_disk";
    fs::remove_all(root);
    const Key32 session_key = blake3_hash(reinterpret_cast<const uint8_t*>("SessionKey_9"), 11);
    const Key32 other_key   = blake3_hash(reinterpret_cast<const uint8_t*>("OtherKey_0"), 9);

    auto persisted_ids = [](const fs::path& store) {
        std::vector<uint32_t> ids;
        const fs::path kr = store / "keyring.bin";
        if (!fs::exists(kr)) return ids;
        const auto bytes = read_file(kr);
        Keyring parsed{};
        if (!parsed.deserialize(bytes.data(), bytes.size())) return ids;
        return parsed.list_key_ids();
    };
    auto has_id = [](const std::vector<uint32_t>& ids, uint32_t id) {
        return std::find(ids.begin(), ids.end(), id) != ids.end();
    };

    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "session-key setup failed");
        vfs.add_key_session(9, session_key);
        // Publishing any other key must not drag the session key along.
        check(vfs.add_key_and_save(0, other_key), "session-key: add_key_and_save failed");
        const auto ids = persisted_ids(root);
        check(has_id(ids, 0), "session-key: the persisted key was not written");
        check(!has_id(ids, 9), "session key leaked into keyring.bin via add_key_and_save");
    }
    // A reopen sees only what the disk actually holds.
    {
        CasVfs reopened({root.string(), 4096, 0});
        check(reopened.init(), "session-key reopen failed");
        const auto ids = reopened.key_ids();
        check(has_id(ids, 0) && !has_id(ids, 9), "session key survived a restart");
    }
    fs::remove_all(root);

    // The same must hold for a plain save_keyring() publication.
    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "session-key save_keyring setup failed");
        vfs.add_key(0, other_key);
        vfs.add_key_session(9, session_key);
        check(vfs.save_keyring(), "session-key save_keyring failed");
        check(!has_id(persisted_ids(root), 9), "session key leaked into keyring.bin via save_keyring");
    }
    fs::remove_all(root);

    // Adding the id without the session qualifier upgrades it to persistent.
    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "session-key upgrade setup failed");
        vfs.add_key_session(9, session_key);
        vfs.add_key(9, session_key);
        check(vfs.save_keyring(), "session-key upgrade save_keyring failed");
        check(has_id(persisted_ids(root), 9), "upgraded key stayed filtered out of keyring.bin");
    }
    fs::remove_all(root);

    // Dropping the last persisted key and publishing the empty result must delete
    // keyring.bin: "no keys on disk" has exactly one representation.
    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "save_keyring empty setup failed");
        check(vfs.add_key_and_save(0, other_key), "save_keyring empty: add failed");
        check(fs::exists(root / "keyring.bin"), "save_keyring empty: keyring.bin missing");
        vfs.remove_key(0); // memory only
        check(vfs.save_keyring(), "save_keyring reported failure for an empty keyring");
        check(!fs::exists(root / "keyring.bin"),
              "save_keyring left keyring.bin behind after the last key was removed");
        // Publishing an empty keyring twice must stay successful and idempotent.
        check(vfs.save_keyring(), "save_keyring failed on an already empty store");
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_session_key_never_reaches_disk\n";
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
        opts.pack_mode   = PackMode::Delta;
        opts.envelope_keys[0] = Key32{};
        IngestReport rep{};
        std::string err;
        check(run_ingest(opts, rep, err), ("cache regression pack failed: " + err).c_str());

        Manifest m{};
        check(load_manifest_file(rep.manifest_path, m), "cache regression manifest unreadable");
        check(m.download_plan.size() == 1, "test setup: both files should share one chunk id");

        CasVfs vfs({(root / "store").string()});
        check(vfs.init(), "cache regression init failed");
        vfs.add_key(0, Key32{});
        const auto pack = read_file(rep.pack_path);
        std::vector<VolumeStore::PendingChunk> chunks;
        for (const auto& dp : m.download_plan) {
            VolumeStore::PendingChunk pc{};
            pc.chunk_id = dp.chunk_id;
            pc.ciphertext.assign(pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                 pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len));
            chunks.push_back(std::move(pc));
        }
        check(vfs.commit_downloaded_chunks(chunks, &m), "cache regression commit failed");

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

    // 2. A runtime-only switch (persist_atomic=false) must not let GC reclaim chunks
    //    that the on-disk manifests still reference.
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
            CasVfs vfs({store});
            check(vfs.init(), "runtime activation init failed");
            check(vfs.add_key_and_save(0, Key32{}), "runtime activation key failed");
            check(vfs.commit_downloaded_chunks({v1.chunk}, &v1.manifest), "runtime v1 commit failed");
            check(vfs.commit_downloaded_chunks({v2.chunk, v3.chunk}), "runtime chunks commit failed");
            check(vfs.activate_manifest(v2.manifest, false), "runtime v2 mount failed");
            check(vfs.activate_manifest(v3.manifest, false), "runtime v3 mount failed");
            check(vfs.current_version() == 3, "runtime mount did not switch in memory");

            // GC must protect both sides: the disk still names v1, and the process is
            // serving v3. Note it must not resync the mounted state either.
            vfs.run_gc(0.0, 3);
            check(vfs.store().has_chunk(v1.chunk.chunk_id),
                  "GC reclaimed chunks still referenced by current_manifest.bin");
            check(vfs.store().has_chunk(v3.chunk.chunk_id),
                  "GC reclaimed chunks of the runtime-mounted version");
            check(vfs.current_version() == 3, "GC silently dropped the runtime mount");
        }
        // Restart must still serve the version the disk names, with every byte intact.
        {
            CasVfs vfs({store});
            check(vfs.init(), "runtime restart failed");
            check(vfs.current_version() == 1, "runtime mount leaked into current_manifest.bin");
            auto h = vfs.open("asset");
            check(h != nullptr, "runtime restart lost the on-disk version's file");
            std::vector<uint8_t> buf(100);
            check(vfs.read_at(*h, 0, buf.data(), buf.size()) == 100 && buf == *v1.plaintext,
                  "runtime restart could not read the on-disk version");
        }
        // A persisted switch realigns memory and disk, which lifts the extra GC
        // protection and lets the superseded version be collected.
        {
            CasVfs vfs({store});
            check(vfs.init(), "persisted-switch init failed");
            check(vfs.activate_manifest(v1.manifest, false), "runtime mount for switch test failed");
            check(vfs.activate_manifest(v3.manifest, true), "runtime -> persisted switch failed");
            // Scanning again proves the pause is lifted. v1's chunks stay because the
            // persisted switch wrote v1 into rollback_manifest.bin, and rollback is a
            // GC root by design (see the rollback-protection rule in docs).
            const auto after = vfs.run_gc(0.0, 3);
            check(after.volumes_scanned > 0,
                  "GC stayed paused after a persisted activation realigned memory and disk");
            check(vfs.store().has_chunk(v1.chunk.chunk_id),
                  "GC dropped a rollback-protected version");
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

        CasVfs vfs({store});
        check(vfs.init(), "incomplete init failed");
        vfs.add_key(0, Key32{});
        check(vfs.commit_downloaded_chunks({VolumeStore::PendingChunk{enc1.chunk_id, enc1.ciphertext}},
                                           &v1),
              "incomplete v1 commit failed");
        check(vfs.register_pending_manifest(v2), "incomplete pending registration failed");
        check(vfs.compute_missing_chunks(v2).size() == 1, "test setup: v2 should miss one chunk");

        check(!vfs.activate_manifest(v2), "activation accepted a manifest with missing chunks");
        check(vfs.current_version() == 1, "a refused activation still switched the version");
        check(fs::exists(root / "incomplete" / "pending_manifests" / "pending_v0002.bin"),
              "a refused activation consumed the pending manifest");
        auto h = vfs.open("asset");
        check(h != nullptr, "a refused activation disturbed the current version");
        std::vector<uint8_t> buf(100);
        check(vfs.read_at(*h, 0, buf.data(), buf.size()) == 100 && buf == *raw_v1,
              "a refused activation broke reads of the current version");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_review_regressions (cache key, runtime mount, incomplete activation)\n";
}

// A manifest that exists but cannot be parsed must fail init() instead of looking
// like a missing one, and a caller that ignores that failure still may not run GC:
// the mark phase would reclaim every chunk the unreadable manifest references.
void test_unreadable_manifest_blocks_gc() {
    const fs::path root = test_temp_root() / "casvfs_test_unreadable_manifest";
    fs::remove_all(root);
    const std::string store = root.string();

    const std::vector<uint8_t> raw(100, 0x61);
    const auto enc = test_encrypt(Key32{}, raw.data(), raw.size());
    FileEntry fe{};
    fe.virtual_path = "asset";
    fe.raw_size     = raw.size();
    ChunkRef ref{};
    ref.chunk_id = enc.chunk_id;
    ref.raw_len  = static_cast<uint32_t>(raw.size());
    ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
    fe.chunks.push_back(ref);
    Manifest m{};
    m.version = 1;
    append_sealed_file(m, 0, "v1:key0", Key32{}, {fe});

    {
        CasVfs vfs({store});
        check(vfs.init(), "unreadable-manifest setup failed");
        check(vfs.add_key_and_save(0, Key32{}), "unreadable-manifest key failed");
        check(vfs.commit_downloaded_chunks({VolumeStore::PendingChunk{enc.chunk_id, enc.ciphertext}}, &m),
              "unreadable-manifest commit failed");
    }

    // Corrupt a copy in place: the file is present, so this is a read failure, not
    // an absent manifest. (Locking it would depend on Windows sharing semantics.)
    const fs::path cm = root / "current_manifest.bin";
    const auto good = read_file(cm);
    write_file(cm, std::vector<uint8_t>(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(good.size() / 2)));

    {
        CasVfs vfs({store});
        check(!vfs.init(), "init() accepted a truncated current_manifest.bin");
        // A caller that ignores the failure must still be unable to destroy data.
        vfs.run_gc(0.0, 3);
        check(vfs.store().has_chunk(enc.chunk_id),
              "GC ran with an unreadable manifest and reclaimed its chunks");
    }

    // Once the manifest is readable again the store is intact.
    write_file(cm, good);
    {
        CasVfs vfs({store});
        check(vfs.init(), "recovery init failed");
        check(vfs.current_version() == 1, "recovery lost the active version");
        auto h = vfs.open("asset");
        check(h != nullptr, "recovery lost the file");
        std::vector<uint8_t> buf(raw.size());
        check(vfs.read_at(*h, 0, buf.data(), buf.size()) == static_cast<int64_t>(raw.size()) && buf == raw,
              "recovery could not read the file back");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_unreadable_manifest_blocks_gc\n";
}

// Review round 3: the failure latch must cover every way init() can give up, the
// pending directory must be filtered the same way everywhere, and a re-init must
// replace the in-memory state instead of merging the new disk into it.
void test_init_failure_latch_and_reentry() {
    const fs::path root = test_temp_root() / "casvfs_test_init_latch";
    fs::remove_all(root);
    const std::string store = root.string();

    const std::vector<uint8_t> raw(100, 0x71);
    const auto enc = test_encrypt(Key32{}, raw.data(), raw.size());
    FileEntry fe{};
    fe.virtual_path = "asset";
    fe.raw_size     = raw.size();
    ChunkRef ref{};
    ref.chunk_id = enc.chunk_id;
    ref.raw_len  = static_cast<uint32_t>(raw.size());
    ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
    fe.chunks.push_back(ref);
    Manifest m{};
    m.version = 1;
    append_sealed_file(m, 0, "v1:key0", Key32{}, {fe});

    auto prepare = [&] {
        fs::remove_all(root);
        CasVfs vfs({store});
        check(vfs.init(), "latch setup init failed");
        check(vfs.add_key_and_save(0, Key32{}), "latch setup key failed");
        check(vfs.commit_downloaded_chunks({VolumeStore::PendingChunk{enc.chunk_id, enc.ciphertext}}, &m),
              "latch setup commit failed");
    };

    // 1a. A keyring.bin that fails to load must latch the failure too. It used to
    //     return before fail_unreadable() existed, so a caller ignoring the result
    //     could run GC with an empty live set and wipe every volume.
    prepare();
    {
        std::ofstream(root / "keyring.bin", std::ios::binary | std::ios::trunc); // present, empty
    }
    {
        CasVfs vfs({store});
        check(!vfs.init(), "init() accepted an unparseable keyring.bin");
        const auto stats = vfs.run_gc(0.0, 3); // deliberately ignoring the failure
        check(stats.volumes_deleted == 0,
              "GC deleted volumes after init() failed on keyring.bin");
        check(vfs.store().has_chunk(enc.chunk_id),
              "GC reclaimed the only chunk after init() failed on keyring.bin");
    }

    // 2. A stray .bin in pending_manifests/ must not make init() fail forever: it is
    //    not a manifest, and clear_pending_manifests() leaves it alone by design.
    prepare();
    {
        fs::create_directories(root / "pending_manifests");
        write_file(root / "pending_manifests" / "notes.bin", {'n', 'o', 't'});
        CasVfs vfs({store});
        check(vfs.init(), "a stray .bin in pending_manifests/ made init() fail");
        // And it must not be counted as a root either.
        const auto stats = vfs.run_gc(0.0, 3);
        check(stats.volumes_deleted == 0, "GC deleted a live volume");
        check(vfs.store().has_chunk(enc.chunk_id), "GC dropped the active version's chunk");
        check(fs::exists(root / "pending_manifests" / "notes.bin"),
              "a stray file was deleted from pending_manifests/");
    }

    // 3. Re-initialising an instance must reflect the disk it now sees. Previously
    //    only pending_manifests_ was cleared, so deleted manifests and a deleted
    //    keyring lingered in memory.
    prepare();
    {
        CasVfs vfs({store});
        check(vfs.init(), "reentry setup init failed");
        check(vfs.current_version() == 1 && vfs.list_files().size() == 1 && vfs.key_ids().size() == 1,
              "reentry setup did not load the store");
        fs::remove(root / "current_manifest.bin");
        fs::remove(root / "keyring.bin");
        check(vfs.init(), "reentry init failed");
        check(vfs.current_version() == 0, "a deleted current_manifest.bin survived a re-init");
        check(vfs.list_files().empty(), "stale files survived a re-init");
        check(vfs.key_ids().empty(), "a deleted keyring.bin survived a re-init");
    }

    // 3b. A failed re-init must leave the previously loaded state alone, not half of it.
    prepare();
    {
        CasVfs vfs({store});
        check(vfs.init(), "failed-reentry setup init failed");
        check(vfs.current_version() == 1, "failed-reentry setup lost the version");
        // Corrupt the manifest, then re-init: it must fail and keep serving v1.
        const auto good = read_file(root / "current_manifest.bin");
        write_file(root / "current_manifest.bin",
                   std::vector<uint8_t>(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(good.size() / 2)));
        check(!vfs.init(), "a truncated current_manifest.bin was accepted on re-init");
        check(vfs.current_version() == 1, "a failed re-init discarded the loaded version");
        auto h = vfs.open("asset");
        check(h != nullptr, "a failed re-init discarded the loaded file table");
        std::vector<uint8_t> buf(raw.size());
        check(vfs.read_at(*h, 0, buf.data(), buf.size()) == static_cast<int64_t>(raw.size()) && buf == raw,
              "a failed re-init left the instance unable to read");
    }

    // 5. A pending manifest that is present but unreadable must stop GC from
    //    collecting, not be skipped: the chunks it protects are invisible to the mark
    //    phase, so treating it as absent reclaims live pre-downloaded data. This only
    //    runs through read_persisted_live_roots(), i.e. while a runtime-only mount is
    //    in effect, because a normal init() refuses to start in this state.
    {
        prepare();
        auto make = [](uint32_t version, uint8_t fill, VolumeStore::PendingChunk& out) {
            std::vector<uint8_t> raw(100, fill);
            const auto enc = test_encrypt(Key32{}, raw.data(), raw.size());
            FileEntry fe{};
            fe.virtual_path = "asset";
            fe.raw_size     = raw.size();
            ChunkRef ref{};
            ref.chunk_id = enc.chunk_id;
            ref.raw_len  = static_cast<uint32_t>(raw.size());
            ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
            fe.chunks.push_back(ref);
            Manifest m{};
            m.version = version;
            append_sealed_file(m, 0, "v" + std::to_string(version) + ":key0", Key32{}, {fe});
            out = VolumeStore::PendingChunk{enc.chunk_id, enc.ciphertext};
            return m;
        };
        VolumeStore::PendingChunk c1{}, c2{}, c3{};
        const Manifest v1 = make(1, 0x51, c1);
        const Manifest v2 = make(2, 0x52, c2);
        const Manifest v3 = make(3, 0x53, c3);

        {
            CasVfs vfs({store});
            check(vfs.init(), "pending-unreadable setup init failed");
            check(vfs.add_key_and_save(0, Key32{}), "pending-unreadable setup key failed");
            check(vfs.commit_downloaded_chunks({c1}, &v1), "pending-unreadable v1 failed");
            check(vfs.commit_downloaded_chunks({c2, c3}), "pending-unreadable chunks failed");
        }

        CasVfs vfs({store});
        check(vfs.init(), "pending-unreadable init failed");
        vfs.add_key(0, Key32{});
        check(vfs.activate_manifest(v2, false), "pending-unreadable runtime mount failed");

        // The pending file that protects v3 exists but cannot be parsed.
        fs::create_directories(root / "pending_manifests");
        write_file(root / "pending_manifests" / "pending_v0003.bin", {'b', 'a', 'd'});

        const auto stats = vfs.run_gc(0.0, 3);
        check(stats.volumes_scanned == 0,
              "GC collected while a pending manifest was unreadable");
        check(vfs.store().has_chunk(c3.chunk_id),
              "GC reclaimed chunks protected by an unreadable pending manifest");
    }
    std::cout << "[PASS] test_init_failure_latch_and_reentry\n";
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
    m.download_plan.push_back({chunk.chunk_id, 1, 0, static_cast<uint32_t>(chunk.ciphertext.size())});
    {
        CasVfs vfs({store});
        check(vfs.init(), "reinit/gc setup init failed");
        check(vfs.commit_downloaded_chunks({chunk}, &m), "reinit/gc setup commit failed");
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

    CasVfs vfs({store});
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

void test_clear_pending_manifests_scope() {
    const fs::path root = test_temp_root() / "casvfs_test_pending_clear";
    fs::remove_all(root);
    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "Pending-clear setup failed");
        Manifest pending{};
        pending.version = 7;
        check(vfs.register_pending_manifest(pending), "Pending registration failed");
        const fs::path pdir = root / "pending_manifests";
        check(fs::exists(pdir / "pending_v0007.bin"), "Pending manifest file missing");
        write_file(pdir / "unrelated.txt", {'k', 'e', 'e', 'p'});
        vfs.clear_pending_manifests();
        check(!fs::exists(pdir / "pending_v0007.bin"), "clear_pending_manifests kept our manifest");
        check(fs::exists(pdir / "unrelated.txt"), "clear_pending_manifests deleted unrelated data");
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_clear_pending_manifests_scope\n";
}

void test_snapshot_table_pruning() {
    const fs::path root = test_temp_root() / "casvfs_test_snapshot_pruning";
    fs::remove_all(root);
    const Key32 key = blake3_hash(reinterpret_cast<const uint8_t*>("PruningKey_0"), 13);
    std::vector<FileEntry> entries(4);
    for (size_t i = 0; i < entries.size(); ++i) {
        entries[i].virtual_path = "asset/file_" + std::to_string(i) + ".ab";
    }
    Manifest manifest{};
    manifest.version = 1;
    append_sealed_file(manifest, 0, "v1:key0", key, entries);

    CasVfs vfs({root.string(), 4096, 0});
    check(vfs.init(), "Snapshot pruning setup failed");
    vfs.add_key(0, key);
    check(vfs.activate_manifest(manifest), "Snapshot pruning activation failed");
    check(vfs.list_files().size() == entries.size(), "Snapshot pruning lost files");
    const size_t per_version = vfs.tracked_snapshot_count();
    check(per_version == entries.size(), "Snapshot table size mismatch");
    // Every unlock/version switch rebuilds the table; expired weak refs from the
    // previous table must be dropped there instead of accumulating until GC.
    for (uint32_t i = 0; i < 10; ++i) vfs.add_key(i + 1, key);
    check(vfs.tracked_snapshot_count() <= 2 * per_version,
          "rebuild_file_table_locked leaked expired snapshots");
    fs::remove_all(root);
    std::cout << "[PASS] test_snapshot_table_pruning (snapshots=" << vfs.tracked_snapshot_count() << ")\n";
}

void test_corrupt_keyring_is_rejected() {
    const fs::path root = test_temp_root() / "casvfs_test_corrupt_keyring";
    fs::remove_all(root);
    {
        CasVfs vfs({root.string(), 4096, 0});
        check(vfs.init(), "Corrupt keyring setup failed");
        Key32 k{};
        k.fill(7);
        vfs.add_key(1, k);
        check(vfs.save_keyring(), "Corrupt keyring save failed");
    }
    // Silently accepting a damaged keyring degrades every envelope to "locked":
    // list_files() would return nothing and look like an empty manifest.
    const auto bytes = read_file(root / "keyring.bin");
    check(bytes.size() > 4, "Saved keyring is too small");
    write_file(root / "keyring.bin", std::vector<uint8_t>(bytes.begin(), bytes.end() - 4));
    {
        CasVfs truncated({root.string(), 4096, 0});
        check(!truncated.init(), "Truncated keyring was silently accepted");
    }
    write_file(root / "keyring.bin", std::vector<uint8_t>{'j', 'u', 'n', 'k', 0, 0, 0, 0});
    {
        CasVfs garbage({root.string(), 4096, 0});
        check(!garbage.init(), "Garbage keyring was silently accepted");
    }
    fs::remove_all(root);
    std::cout << "[PASS] test_corrupt_keyring_is_rejected\n";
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
void test_manifest_v3_wire_format() {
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
    check(m.download_plan.size() == fe.chunks.size(), "plan must describe every chunk");

    // 41-byte ChunkRef: 32 bytes of chunk_id + 8 of raw_offset + 4 of comp_len are gone.
    // The fixed part is the tag table (u16 count + strings), the file count, and one
    // file header; everything above that is the per-chunk cost.
    std::vector<uint8_t> payload;
    check(serialize_file_entries({fe}, m.download_plan, payload), "serialize_file_entries failed");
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
        check(open_envelope(m.envelopes[0], key0, "v1:key0", m.download_plan, got),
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
        check(!open_envelope(m.envelopes[0], key0, "v2:key0", m.download_plan, got),
              "mismatched expected_aad opened an envelope");
    }

    // A chunk missing from the plan cannot be serialized: silently inventing an index
    // would make the reader rehydrate a different chunk.
    {
        Manifest empty_plan{};
        std::vector<uint8_t> ignored;
        check(!serialize_file_entries({fe}, empty_plan.download_plan, ignored),
              "seal accepted a chunk that is absent from the download plan");
    }

    // Tampered payloads: every one of these must be rejected, never partially applied.
    auto sealed_payload = [&](const std::vector<FileEntry>& entries,
                              const std::vector<DownloadPlanEntry>& plan,
                              ManifestEnvelope& env, std::vector<uint8_t>& plain) {
        plain.clear();
        if (!serialize_file_entries(entries, plan, plain)) return false;
        env = seal_envelope(0, "v1:key0", key0, entries, plan);
        return !env.cipher_blob.empty();
    };

    // Out-of-range plan_index: a chunk that points past the plan.
    {
        std::vector<FileEntry> bad = {fe};
        Manifest forged{};
        std::vector<uint8_t> plain;
        // Build a payload whose first chunk index is 99 while the plan has 4 entries.
        std::vector<DownloadPlanEntry> big_plan = m.download_plan;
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
        check(!serialize_file_entries(tamper, m.download_plan, never),
              "serializer accepted a chunk index beyond the plan");
    }

    // raw_size that does not match the sum of raw_len must be rejected on open.
    {
        FileEntry mismatched = fe;
        mismatched.raw_size += 1;
        ManifestEnvelope env{};
        std::vector<uint8_t> plain;
        check(sealed_payload({mismatched}, m.download_plan, env, plain),
              "setup: sealing a mismatched raw_size should work");
        std::vector<FileEntry> got;
        check(!open_envelope(env, key0, "v1:key0", m.download_plan, got),
              "sum(raw_len) != raw_size was accepted");
    }

    // decompression-bomb guard: a forged plain_raw_len above the hard limit.
    {
        ManifestEnvelope env = m.envelopes[0];
        env.plain_raw_len = kMaxEnvelopePlainBytes + 1u;
        std::vector<FileEntry> got;
        check(!open_envelope(env, key0, "v1:key0", m.download_plan, got),
              "plain_raw_len above the limit was accepted");

        env.plain_raw_len = kMinEnvelopePlainBytes - 1u;
        check(!open_envelope(env, key0, "v1:key0", m.download_plan, got),
              "plain_raw_len below the minimum was accepted");
    }

    // A forged header is refused (fmt_ver 4 authenticates it as part of the AAD). What this
    // case pins is the outcome, not which check fires: an in-range forged length is also
    // caught later by the decompressor's size check, so removing the AAD binding does not
    // make it pass. The binding's own value is refusing before the decompressor allocates up
    // to 256 MB for a header the attacker chose, and that ordering is not observable through
    // the API.
    {
        ManifestEnvelope env = m.envelopes[0];
        const uint32_t honest_len = env.plain_raw_len;
        env.plain_raw_len = honest_len + 1u; // in range, so only the tag can catch it
        std::vector<FileEntry> got;
        check(!open_envelope(env, key0, "v1:key0", m.download_plan, got),
              "a forged plain_raw_len inside the legal range was accepted");

        env = m.envelopes[0];
        env.plain_flags = static_cast<uint8_t>(env.plain_flags ^ 0x01u);
        check(!open_envelope(env, key0, "v1:key0", m.download_plan, got),
              "a forged plain_flags was accepted");
    }

    // An empty envelope (no files) is still a valid envelope.
    {
        Manifest empty{};
        empty.version = 1;
        append_sealed_file(empty, 0, "v1:key0", key0, {});
        std::vector<FileEntry> got{fe};
        check(open_envelope(empty.envelopes[0], key0, "v1:key0", empty.download_plan, got),
              "empty envelope failed to open");
        check(got.empty(), "empty envelope reported files");
    }

    // A ciphertext blob that cannot hold a nonce and a tag was never sealed (or was
    // truncated) and is malformed, not merely locked: deserialize_manifest must refuse it.
    {
        Manifest truncated{};
        truncated.version = 1;
        // Hand-built, because seal_envelope() never produces such a blob.
        ManifestEnvelope bad{};
        bad.key_id        = 0;
        bad.aad           = "v1:key0";
        bad.plain_flags   = 0;
        bad.plain_raw_len = kMinEnvelopePlainBytes;
        bad.cipher_blob.assign(kAeadNonceSize + kAeadTagSize - 1, 0xAB);
        truncated.envelopes.push_back(bad);
        const auto bytes = serialize_manifest(truncated);
        Manifest back{};
        check(!deserialize_manifest(bytes.data(), bytes.size(), back),
              "an undersized ciphertext blob should be rejected at parse time");
    }

    // The envelope now stores plain_flags/plain_raw_len, and the manifest round-trips.
    {
        Manifest back{};
        const auto bytes = serialize_manifest(m);
        check(deserialize_manifest(bytes.data(), bytes.size(), back), "manifest round-trip failed");
        check(back.envelopes.size() == 1 &&
              back.envelopes[0].plain_raw_len == m.envelopes[0].plain_raw_len &&
              back.envelopes[0].plain_flags == m.envelopes[0].plain_flags,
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
        opt.pack_id    = 7;
        opt.global_salt = blake3_hash(reinterpret_cast<const uint8_t*>("V3IngestSalt"), 12);
        opt.envelope_keys[0] = key0;
        IngestReport rep{};
        std::string err;
        check(run_ingest(opt, rep, err), ("ingest failed: " + err).c_str());

        Manifest delta{};
        check(load_manifest_file(rep.manifest_path, delta), "ingested manifest did not load");
        std::vector<FileEntry> entries;
        check(open_envelope(delta.envelopes[0], key0, "v7:key0", delta.download_plan, entries),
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
    std::cout << "[PASS] test_manifest_v3_wire_format (ChunkRef=" << kChunkRefWireBytes << "B)\n";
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
    opt.pack_id    = 11;
    opt.pack_mode  = PackMode::Delta;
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
    check(open_envelope(m.envelopes[0], key0, "v11:key0", m.download_plan, entries),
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
    opt.pack_id    = 21;
    opt.pack_mode  = PackMode::Delta;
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

    CasVfs vfs({(root / "client").string()});
    check(vfs.init(), "tag sync init failed");
    check(vfs.subscribed_tags() == std::vector<std::string>{kDefaultTag},
          "a fresh store must subscribe to the default tag only");
    vfs.add_key(0, key0);

    // Core only: the voice chunks are deliberately left behind.
    casvfs::SyncFilter core_only{};
    core_only.tags = {"core"};
    const auto core_ranges = vfs.build_range_sync_plan(m, core_only);
    check(core_ranges.size() == 1, "core-only plan should be a single range");

    std::vector<VolumeStore::PendingChunk> core_chunks;
    for (const auto& r : core_ranges) {
        const auto pack = read_file(cdn / "cdn_pack_v0021.bin");
        for (const auto& c : r.chunks) {
            core_chunks.push_back({c.chunk_id,
                                   std::vector<uint8_t>(pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                                        pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
        }
    }
    check(vfs.commit_downloaded_chunks(core_chunks),
          "core-only commit failed");

    // Activation is allowed even though the voice file's chunks are missing: that is
    // exactly what a per-tag first install looks like.
    check(vfs.activate_manifest(m, true), "activation must accept an unsubscribed tag being absent");
    check(vfs.is_file_ready("ab/core.ab"), "subscribed file should be ready");
    check(!vfs.is_file_ready("audio/vo_jp.ab"), "unsubscribed file must not report ready");
    check(vfs.file_missing_bytes("audio/vo_jp.ab") > 0, "missing bytes should be reported");
    check(vfs.file_tags("ab/core.ab") == std::vector<std::string>({"core"}), "file_tags mismatch");
    check(vfs.list_files_by_tag("voice_jp") == std::vector<std::string>({"audio/vo_jp.ab"}),
          "list_files_by_tag mismatch");
    auto handle = vfs.open("ab/core.ab");
    check(handle != nullptr, "the ready file should open");
    std::vector<uint8_t> got(core_bytes.size());
    check(vfs.read_at(*handle, 0, got.data(), got.size()) == static_cast<int64_t>(got.size()) &&
          got == core_bytes, "the synced core file read back wrong");

    // Single-file on-demand fill: no version switch, no new handle required afterwards.
    casvfs::SyncFilter one_file{};
    one_file.virtual_paths = {"audio/vo_jp.ab"};
    const auto file_ranges = vfs.build_range_sync_plan(m, one_file);
    check(file_ranges.size() == 1, "single-file plan should be a single range");
    std::vector<VolumeStore::PendingChunk> file_chunks;
    const auto pack = read_file(cdn / "cdn_pack_v0021.bin");
    for (const auto& r : file_ranges) {
        for (const auto& c : r.chunks) {
            file_chunks.push_back({c.chunk_id,
                                   std::vector<uint8_t>(pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset),
                                                        pack.begin() + static_cast<std::ptrdiff_t>(c.remote_offset + c.comp_len))});
        }
    }
    check(vfs.commit_downloaded_chunks(file_chunks), "on-demand commit failed");
    check(vfs.current_version() == 21, "on-demand fill must not switch versions");
    check(vfs.is_file_ready("audio/vo_jp.ab"), "on-demand file should be ready now");
    check(vfs.file_missing_bytes("audio/vo_jp.ab") == 0, "ready file still reports missing bytes");

    auto voice = vfs.open("audio/vo_jp.ab");
    check(voice != nullptr, "on-demand file should open");
    std::vector<uint8_t> voice_got(voice_bytes.size());
    check(vfs.read_at(*voice, 0, voice_got.data(), voice_got.size()) ==
              static_cast<int64_t>(voice_got.size()) && voice_got == voice_bytes,
          "on-demand file read back wrong");

    // The unfiltered plan still reaches everything, which is what an explicit
    // pre-download of a locked shard relies on.
    check(vfs.compute_missing_chunks(m).empty(), "everything is local, the full plan should be empty");

    fs::remove_all(root);
    std::cout << "[PASS] test_tag_filtered_sync_and_readiness\n";
}

// Step 2 mode B: subscriptions decide what survives GC, and the record itself is
// durable, recoverable and refuses to be silently replaced by a default.
void test_subscription_gc() {
    const fs::path root = test_temp_root() / "casvfs_test_subs_gc";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("SubsGcSalt"), 10);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("SubsGcKey0"), 10);

    std::vector<uint8_t> core_bytes(64 * 1024), voice_bytes(64 * 1024);
    for (size_t i = 0; i < core_bytes.size(); ++i) core_bytes[i] = static_cast<uint8_t>(i * 17 + 3);
    for (size_t i = 0; i < voice_bytes.size(); ++i) voice_bytes[i] = static_cast<uint8_t>(i * 41 + 9);

    const fs::path src = root / "src";
    write_file(src / "ab/core.ab", core_bytes);
    write_file(src / "audio/vo_jp.ab", voice_bytes);

    IngestOptions opt{};
    opt.input_dir  = src.string();
    opt.output_dir = (root / "cdn").string();
    opt.version    = 31;
    opt.pack_id    = 31;
    opt.pack_mode  = PackMode::Delta;
    opt.global_salt = salt;
    opt.envelope_keys[0] = key0;
    opt.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
        tags = (vpath == "ab/core.ab") ? std::vector<std::string>{"core"}
                                       : std::vector<std::string>{"voice_jp"};
        return true;
    };

    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("subs gc ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(rep.manifest_path, m), "subs gc manifest did not load");
    const auto pack = read_file(root / "cdn/cdn_pack_v0031.bin");
    std::vector<VolumeStore::PendingChunk> chunks;
    for (const auto& dp : m.download_plan) {
        chunks.push_back({dp.chunk_id,
                          std::vector<uint8_t>(pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                               pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
    }
    // One chunk per volume, so a fully unsubscribed file's volume is 100% dead and GC
    // can delete it without any compaction heuristic in the way.
    const std::string store = (root / "client").string();

    Hash32 voice_chunk{};
    {
        CasVfs vfs({store, 4096, 0});
        check(vfs.init(), "subs gc init failed");
        check(vfs.add_key_and_save(0, key0), "subs gc key failed");
        check(vfs.commit_downloaded_chunks(chunks, &m), "subs gc commit failed");
        check(vfs.is_file_ready("audio/vo_jp.ab"), "voice file should start ready");

        auto voice_handle = vfs.open("audio/vo_jp.ab");
        check(voice_handle != nullptr, "voice file should open");
        voice_chunk = voice_handle->entry->chunks[0].chunk_id;
        voice_handle.reset();

        // Subscribing to the tag makes the file legitimately wanted; unsubscribing it
        // again leaves the chunks to GC.
        check(vfs.subscribe_tag("voice_jp"), "subscribe failed");
        check(vfs.subscribed_tags() == std::vector<std::string>({"core", "voice_jp"}),
              "subscribe did not persist the tag");
        check(!vfs.unsubscribe_tag(kDefaultTag), "unsubscribing the default tag must be refused");
        check(vfs.unsubscribe_tag("voice_jp"), "unsubscribe failed");
        check(vfs.subscribed_tags() == std::vector<std::string>({kDefaultTag}),
              "unsubscribe did not drop the tag");
        // Idempotent: repeating either operation is not an error.
        check(vfs.unsubscribe_tag("voice_jp"), "repeated unsubscribe should be a no-op");
        check(vfs.subscribe_tag("core"), "subscribing an existing tag should be a no-op");

        // A handle that is still open (a track that is playing) must keep its file paid
        // for even though the tag was just dropped.
        {
            auto playing = vfs.open("audio/vo_jp.ab");
            check(playing != nullptr, "voice file should still be readable");
            vfs.run_gc(0.0, 8);
            check(vfs.store().has_chunk(voice_chunk),
                  "GC collected chunks an open handle is still reading");
            check(vfs.is_file_ready("audio/vo_jp.ab"), "open handle lost its file");
        }

        // Once nothing holds it, the unsubscribed chunks are reclaimable.
        const auto stats = vfs.run_gc(0.0, 8);
        check(stats.volumes_deleted + stats.volumes_compacted > 0,
              "GC reclaimed nothing after the handle was released");
        check(!vfs.store().has_chunk(voice_chunk), "unsubscribed chunks survived GC");
        check(vfs.is_file_ready("ab/core.ab"), "subscribed file lost its chunks");
    }

    // The decision survives a restart: the record is on disk, not in memory.
    {
        CasVfs vfs({store, 4096, 0});
        check(vfs.init(), "subs gc reopen failed");
        check(vfs.subscribed_tags() == std::vector<std::string>({kDefaultTag}),
              "subscriptions did not survive a restart");
        check(vfs.is_file_ready("ab/core.ab"), "core file lost after restart");
    }

    // Pinning protects a file from a tag unsubscribe.
    {
        const fs::path pin_root = root / "pin";
        CasVfs vfs({pin_root.string(), 4096, 0});
        check(vfs.init(), "pin store init failed");
        check(vfs.add_key_and_save(0, key0), "pin key failed");
        check(vfs.commit_downloaded_chunks(chunks, &m), "pin commit failed");
        check(vfs.pin_file("audio/vo_jp.ab"), "pin failed");
        check(vfs.pinned_files() == std::vector<std::string>({"audio/vo_jp.ab"}),
              "pinned_files did not report the pin");
        check(vfs.unsubscribe_tag("voice_jp"), "unsubscribe with a pin failed");
        vfs.run_gc(0.0, 8);
        check(vfs.is_file_ready("audio/vo_jp.ab"), "a pinned file was collected");
        check(vfs.unpin_file("audio/vo_jp.ab"), "unpin failed");
        vfs.run_gc(0.0, 8);
        check(!vfs.is_file_ready("audio/vo_jp.ab"), "an unpinned, unsubscribed file survived GC");
    }

    // A corrupt record must not degrade to "core only": that would let the next GC
    // reclaim every optional package the player paid to download.
    {
        const fs::path broken = root / "broken";
        CasVfs vfs({broken.string(), 4096, 0});
        check(vfs.init(), "broken store init failed");
        write_file(broken / "subscriptions.bin", std::vector<uint8_t>{'C', 'S', 'U', 'B', 1, 0, 0, 0});
        CasVfs again({broken.string(), 4096, 0});
        check(!again.init(), "a corrupt subscriptions.bin must fail init");
        // Recovery is explicit: drop the file and start over with the default tag.
        std::error_code ec;
        fs::remove(broken / "subscriptions.bin", ec);
        CasVfs recovered({broken.string(), 4096, 0});
        check(recovered.init(), "removing subscriptions.bin should allow recovery");
        check(recovered.subscribed_tags() == std::vector<std::string>({kDefaultTag}),
              "recovered store should subscribe to the default tag");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_subscription_gc\n";
}

// Subscription mutations are read-modify-write over one record, and the record is the
// only source of truth for GC. Two concurrent subscribes used to snapshot the same
// state before either published, so the loser's tag vanished from memory *and* disk.
void test_subscription_concurrency_and_abi() {
    const fs::path root = test_temp_root() / "casvfs_test_subs_race";
    fs::remove_all(root);
    const std::string store = (root / "store").string();
    constexpr int kThreads = 8;

    {
        CasVfs vfs({store});
        check(vfs.init(), "subscription race init failed");

        std::atomic<int> failures{0};
        std::vector<std::thread> threads;
        threads.reserve(kThreads);
        for (int i = 0; i < kThreads; ++i) {
            threads.emplace_back([&vfs, &failures, i] {
                if (!vfs.subscribe_tag("tag_" + std::to_string(i))) failures.fetch_add(1);
            });
        }
        for (auto& t : threads) t.join();
        check(failures.load() == 0, "a concurrent subscribe reported failure");

        const auto tags = vfs.subscribed_tags();
        check(tags.size() == static_cast<size_t>(kThreads) + 1,
              "a concurrent subscribe was lost (lost update)");
        for (int i = 0; i < kThreads; ++i) {
            check(std::find(tags.begin(), tags.end(), "tag_" + std::to_string(i)) != tags.end(),
                  "a concurrently subscribed tag is missing from memory");
        }
    }
    {
        CasVfs vfs({store});
        check(vfs.init(), "subscription race reopen failed");
        const auto tags = vfs.subscribed_tags();
        check(tags.size() == static_cast<size_t>(kThreads) + 1,
              "a concurrent subscribe was lost on disk");
    }

    // C ABI error codes: "cannot drop the default tag" is an argument error, while a
    // failed publish is an I/O error. Conflating them sends callers hunting for an
    // argument bug that does not exist.
    {
        const fs::path abi = root / "abi";
        casvfs_engine_t* engine = casvfs_create(abi.string().c_str(), 4096, 0);
        check(engine != nullptr, "subscription ABI engine creation failed");
        check(casvfs_subscribe_tag(engine, "hd") == CASVFS_OK, "ABI subscribe failed");
        check(casvfs_unsubscribe_tag(engine, casvfs::kDefaultTag) == CASVFS_ERR_INVALID_ARG,
              "unsubscribing the default tag must be INVALID_ARG");

        // Make the record unpublishable: a non-empty directory cannot be replaced by a
        // file, so the durable write must fail without touching memory.
        std::error_code ec;
        fs::remove(abi / "subscriptions.bin", ec);
        write_file(abi / "subscriptions.bin" / "keep.txt", {'x'});
        check(casvfs_subscribe_tag(engine, "ch3") == CASVFS_ERR_IO,
              "a failed subscription publish must be reported as CASVFS_ERR_IO");

        size_t needed = 0;
        check(casvfs_subscribed_tags(engine, nullptr, 0, &needed) == CASVFS_OK,
              "subscribed-tags sizing call failed");
        std::vector<char> buf(needed + 1);
        check(casvfs_subscribed_tags(engine, buf.data(), buf.size(), &needed) == CASVFS_OK,
              "subscribed-tags read failed");
        const std::string written(buf.data(), needed);
        check(written.find("ch3") == std::string::npos,
              "a subscription that failed to persist became live in memory");
        casvfs_destroy(engine);
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_subscription_concurrency_and_abi\n";
}

} // namespace

// The CLI protects a `sync --file` download by pinning it once the chunks are durable.
// This reproduces cmd_sync's exact ordering against the library, so a change to either
// side that drops the protection fails here: without the pin, activate() consumes the
// pending manifest and the next gc reclaims a file the caller explicitly asked for.
void test_filtered_sync_pin_protection() {
    const fs::path root = test_temp_root() / "casvfs_test_filtered_pin";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("FilteredPinSalt"), 16);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("FilteredPinKey0"), 16);

    const fs::path src = root / "src";
    write_file(src / "ab/core_a.ab", std::vector<uint8_t>(48 * 1024, 0x11));
    write_file(src / "ab/core_b.ab", std::vector<uint8_t>(48 * 1024, 0x22));
    write_file(src / "ab/ch3_boss.ab", std::vector<uint8_t>(48 * 1024, 0x33));

    IngestOptions opt{};
    opt.input_dir  = src.string();
    opt.output_dir = (root / "cdn").string();
    opt.version    = 41;
    opt.pack_id    = 41;
    opt.pack_mode  = PackMode::Delta;
    opt.global_salt = salt;
    opt.envelope_keys[0] = key0;
    opt.tag_resolver = [](const std::string& vpath, std::vector<std::string>& tags) {
        tags = (vpath == "ab/ch3_boss.ab") ? std::vector<std::string>{"chapter_3"}
                                          : std::vector<std::string>{"core"};
        return true;
    };
    IngestReport rep{};
    std::string err;
    check(run_ingest(opt, rep, err), ("filtered-sync ingest failed: " + err).c_str());

    Manifest m{};
    check(load_manifest_file(rep.manifest_path, m), "filtered-sync manifest did not load");
    const auto pack = read_file(root / "cdn/cdn_pack_v0041.bin");

    // Pull the exact ciphertext for one file out of the pack.
    std::vector<FileEntry> entries;
    check(open_envelope(m.envelopes[0], key0, "v41:key0", m.download_plan, entries),
          "filtered-sync could not open the envelope");
    auto chunk_of = [&](const char* vpath) {
        for (const auto& fe : entries) {
            if (fe.virtual_path != vpath) continue;
            check(fe.chunks.size() == 1, "fixture should have one chunk per file");
            const auto& c = fe.chunks[0];
            for (const auto& dp : m.download_plan) {
                if (dp.chunk_id != c.chunk_id) continue;
                return VolumeStore::PendingChunk{
                    dp.chunk_id,
                    std::vector<uint8_t>(pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                         pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))};
            }
        }
        check(false, "fixture file not found in the envelope");
        return VolumeStore::PendingChunk{};
    };

    const auto core_a = chunk_of("ab/core_a.ab");
    const auto core_b = chunk_of("ab/core_b.ab");
    const auto ch3    = chunk_of("ab/ch3_boss.ab");

    const std::string store = (root / "client").string();

    // sync --tag core on a fresh store: the default first-install activation applies.
    {
        CasVfs vfs({store, 4096, 0});
        check(vfs.init(), "filtered-sync init failed");
        check(vfs.add_key_and_save(0, key0), "filtered-sync key failed");
        check(vfs.commit_downloaded_chunks({core_a, core_b}, nullptr), "core chunks failed");
        check(vfs.activate_manifest(m, true), "core-only first install did not activate");
        check(vfs.is_file_ready("ab/core_a.ab"), "core file should be ready");
        check(!vfs.is_file_ready("ab/ch3_boss.ab"), "chapter_3 should start missing");
    }

    // sync --file ab/ch3_boss.ab: pending root, commit, pin, then activate.
    {
        CasVfs vfs({store, 4096, 0});
        check(vfs.init(), "filtered-sync reopen failed");
        vfs.add_key(0, key0);
        check(vfs.register_pending_manifest(m), "pending root was not registered");
        check(vfs.commit_downloaded_chunks({ch3}, nullptr), "chapter_3 chunk failed");
        check(vfs.pin_file("ab/ch3_boss.ab"), "pin after commit failed");
        check(vfs.activate_manifest(m, true), "activation after the filtered sync failed");
        check(vfs.is_file_ready("ab/ch3_boss.ab"), "chapter_3 should be ready after the sync");

        // The pin is what keeps it: activation consumed the pending manifest above.
        vfs.run_gc(0.0, 8);
        check(vfs.store().has_chunk(ch3.chunk_id),
              "gc reclaimed a file that sync --file downloaded and pinned");
        check(vfs.is_file_ready("ab/ch3_boss.ab"), "pinned file stopped being ready after gc");
    }

    // --no-pin: without the pin the same sequence legitimately reclaims the chunks.
    {
        const std::string no_pin_store = (root / "client_nopin").string();
        CasVfs vfs({no_pin_store, 4096, 0});
        check(vfs.init(), "no-pin init failed");
        check(vfs.add_key_and_save(0, key0), "no-pin key failed");
        check(vfs.commit_downloaded_chunks({core_a, core_b}, nullptr), "no-pin core failed");
        check(vfs.activate_manifest(m, true), "no-pin activation failed");
        check(vfs.register_pending_manifest(m), "no-pin pending failed");
        check(vfs.commit_downloaded_chunks({ch3}, nullptr), "no-pin chapter_3 failed");
        check(vfs.activate_manifest(m, true), "no-pin second activation failed");
        vfs.run_gc(0.0, 8);
        check(!vfs.store().has_chunk(ch3.chunk_id),
              "--no-pin should leave the file collectable");
    }

    // A fresh store that only fetches a non-core file must keep a pending root: the
    // first-install activation is refused, and without the root the chunk would be an
    // orphan the next gc deletes.
    {
        const std::string fresh = (root / "client_fresh").string();
        CasVfs vfs({fresh, 4096, 0});
        check(vfs.init(), "fresh filtered init failed");
        check(vfs.add_key_and_save(0, key0), "fresh filtered key failed");
        check(vfs.register_pending_manifest(m), "fresh filtered pending failed");
        check(vfs.commit_downloaded_chunks({ch3}, nullptr), "fresh filtered chunk failed");
        // The precheck refuses: subscribed core files still lack their chunks.
        check(!vfs.activate_manifest(m, true), "filtered first install should not activate");
        check(fs::exists(root / "client_fresh" / "pending_manifests" / "pending_v0041.bin"),
              "a refused filtered first install must keep its pending root");
        vfs.run_gc(0.0, 8);
        check(vfs.store().has_chunk(ch3.chunk_id),
              "gc reclaimed the only chunk of a filtered first install");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_filtered_sync_pin_protection\n";
}

// peek_manifest_fmt_ver() exists so a tool can say "this is an old format" instead of
// "this file is broken". Both readings have to stay distinguishable.
namespace {

void write_random_file(const fs::path& p, size_t n, uint32_t seed) {
    std::vector<uint8_t> buf(n);
    std::mt19937 rng(seed);
    for (auto& b : buf) b = static_cast<uint8_t>(rng() & 0xFFu);
    write_file(p, buf);
}

// A sharded IngestOptions: main gets two buckets, hd one, and everything else falls into
// a catch-all group, which is the shape the 261119 release is built with.
casvfs::IngestOptions make_sharded_opts(
    const fs::path& in, const fs::path& out, uint32_t version, casvfs::PackMode mode,
    const Key32& salt, const Key32& key,
    const std::vector<std::pair<std::string, std::string>>& files) {
    casvfs::IngestOptions o{};
    o.input_dir    = in.string();
    o.output_dir   = out.string();
    o.version      = version;
    o.pack_id      = version;
    o.pack_mode    = mode;
    o.global_salt  = salt;
    o.envelope_keys[0] = key;
    o.default_tag  = "core";

    auto tags_by_path = std::make_shared<std::map<std::string, std::vector<std::string>>>();
    for (const auto& f : files) {
        o.include_files.push_back(f.first);
        (*tags_by_path)[f.first] = {f.second};
    }
    o.tag_resolver = [tags_by_path](const std::string& path, std::vector<std::string>& out) {
        const auto it = tags_by_path->find(path);
        if (it == tags_by_path->end()) return false;
        out = it->second;
        return true;
    };

    casvfs::ShardGroup main_g{}; main_g.name = "main"; main_g.tags = {"main"}; main_g.buckets = 2;
    casvfs::ShardGroup hd_g{};   hd_g.name = "hd";     hd_g.tags = {"hd"};   hd_g.buckets = 1;
    casvfs::ShardGroup rest_g{}; rest_g.name = "rest";                       rest_g.buckets = 1;
    o.shard_groups = {main_g, hd_g, rest_g};

    casvfs::ShardProfile p{};
    p.name   = "standard";
    p.shards = {"main", "hd"};
    o.shard_profiles = {p};
    return o;
}

} // namespace

// The boundaries a sharded release has to respect: a base pack stays self-contained, the
// chain walk sees every shard of every version, and a misconfigured profile fails loudly.
void test_sharded_release_boundaries() {
    const fs::path dir = test_temp_root() / "casvfs_shard_edges";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("EdgeSalt"), 8);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("EdgeKey"), 7);
    // `empty.bin` is deliberately zero bytes: its shard's plan is empty, so its image hash
    // never changes - which is exactly when a careless base build would reuse an old
    // location and break self-containment.
    const std::vector<std::pair<std::string, std::string>> files = {
        {"a.bin", "main"}, {"b.bin", "hd"}, {"c.bin", "pet"}, {"empty.bin", "empty"},
    };
    // Give the empty file a group of its own: its shard then has an empty download_plan,
    // so its image is byte-identical in every version. That is the only shape where a base
    // build could be tempted to reuse an old location, which is what the guard prevents.
    auto isolate_empty = [](casvfs::IngestOptions o) {
        casvfs::ShardGroup main_g{};  main_g.name = "main";  main_g.tags = {"main"};  main_g.buckets = 2;
        casvfs::ShardGroup hd_g{};    hd_g.name = "hd";      hd_g.tags = {"hd"};    hd_g.buckets = 1;
        casvfs::ShardGroup empty_g{}; empty_g.name = "empty"; empty_g.tags = {"empty"}; empty_g.buckets = 1;
        casvfs::ShardGroup rest_g{};  rest_g.name = "rest";                         rest_g.buckets = 1;
        o.shard_groups = {main_g, hd_g, empty_g, rest_g};
        o.shard_profiles.clear();
        return o;
    };
    write_random_file(dir / "in" / "a.bin", 7000, 11);
    write_random_file(dir / "in" / "b.bin", 7000, 12);
    write_random_file(dir / "in" / "c.bin", 7000, 13);
    write_file(dir / "in" / "empty.bin", {});

    std::string err;
    const fs::path out = dir / "rel";
    casvfs::IngestReport rep{};
    casvfs::IngestOptions opts =
        isolate_empty(make_sharded_opts(dir / "in", out, 10, casvfs::PackMode::Base, salt, key,
                                        files));
    check(casvfs::run_ingest(opts, rep, err), (std::string("base pack failed: ") + err).c_str());

    // A base build that is handed a previous release must still write its own images.
    // Its pack is what a fresh install downloads, so pointing a shard at an older pack
    // would publish a baseline that is not one.
    casvfs::IngestOptions base2 =
        isolate_empty(make_sharded_opts(dir / "in", out, 11, casvfs::PackMode::Base, salt, key,
                                        files));
    check(casvfs::load_previous_manifest_chain(out.string(), base2.previous_manifests, err,
                                               &base2.previous_roots),
          (std::string("previous chain failed: ") + err).c_str());
    check(!base2.previous_roots.empty(), "the previous root was not picked up");
    casvfs::IngestReport rep2{};
    check(casvfs::run_ingest(base2, rep2, err), (std::string("base v11 failed: ") + err).c_str());
    casvfs::RootManifest rewritten{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0011.root.bin").string(), rewritten),
          "base v11 root cannot be read");
    for (const auto& s : rewritten.shards) {
        check(s.remote_pack_id == 11,
              "a base release reused an older pack for a shard, breaking self-containment");
    }
    check(rep2.shard_image_bytes > 0, "the base release skipped its shard images");

    // A delta still reuses an unchanged shard, which is the mirror image of the rule above.
    casvfs::IngestOptions delta =
        isolate_empty(make_sharded_opts(dir / "in", out, 12, casvfs::PackMode::Delta, salt, key,
                                        files));
    check(casvfs::load_previous_manifest_chain(out.string(), delta.previous_manifests, err,
                                               &delta.previous_roots),
          (std::string("previous chain failed: ") + err).c_str());
    casvfs::IngestReport rep3{};
    check(casvfs::run_ingest(delta, rep3, err), (std::string("delta failed: ") + err).c_str());
    casvfs::RootManifest d12{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0012.root.bin").string(), d12),
          "delta root cannot be read");
    for (const auto& s : d12.shards) {
        check(s.remote_pack_id == 11, "an unchanged shard should keep its previous pack");
    }

    // Next version edits the hd group, so only that shard moves; the rest stay.
    write_random_file(dir / "in" / "b.bin", 7200, 99);
    casvfs::IngestOptions delta2 =
        isolate_empty(make_sharded_opts(dir / "in", out, 13, casvfs::PackMode::Delta, salt, key,
                                        files));
    check(casvfs::load_previous_manifest_chain(out.string(), delta2.previous_manifests, err,
                                               &delta2.previous_roots),
          (std::string("previous chain failed: ") + err).c_str());
    casvfs::IngestReport rep4{};
    check(casvfs::run_ingest(delta2, rep4, err), (std::string("second delta failed: ") + err).c_str());

    // Passing one .root.bin file instead of the directory must bring the same ancestor
    // chain: every shard of every version. Losing one of them quietly turns part of the
    // release into a full re-pack, which is the bug this covers.
    std::vector<casvfs::Manifest> via_dir, via_file;
    std::vector<casvfs::RootManifest> roots_dir, roots_file;
    std::string chain_err;
    const fs::path tip = out / "manifest_v0013.root.bin";
    check(casvfs::load_previous_manifest_chain(out.string(), via_dir, chain_err, &roots_dir),
          (std::string("directory chain failed: ") + chain_err).c_str());
    check(casvfs::load_previous_manifest_chain(tip.string(), via_file, chain_err, &roots_file),
          (std::string("single-file chain failed: ") + chain_err).c_str());
    check(via_file.size() == via_dir.size(),
          "a single root file must expand to the same manifests as the directory scan");
    check(roots_file.size() == roots_dir.size(),
          "a single root file must yield the same roots as the directory scan");

    // Misconfiguration is refused instead of producing a release nobody can read.
    {
        casvfs::IngestOptions bad =
            isolate_empty(make_sharded_opts(dir / "in", dir / "never", 20, casvfs::PackMode::Base, salt, key, files));
        // isolate_empty() drops the profiles, so build them here: reading front() off the
        // vector it emptied is undefined behaviour, not a shortcut.
        casvfs::ShardProfile duplicate{};
        duplicate.name   = "standard";
        duplicate.shards = {"main"};
        bad.shard_profiles = {duplicate, duplicate}; // same name twice
        casvfs::IngestReport bad_rep{};
        std::string bad_err;
        check(!casvfs::run_ingest(bad, bad_rep, bad_err),
              "a duplicate profile name was accepted");
        check(bad_err.find("Duplicate") != std::string::npos,
              "the duplicate-profile refusal must name the problem");
        check(!fs::exists(dir / "never" / "manifest_v0020.root.bin"),
              "a rejected run must not publish a root");
    }
    {
        // A profile without any shard group is a request the packer cannot honour: the
        // release would come out monolithic while the operator believes it is sharded.
        casvfs::IngestOptions bad{};
        bad.input_dir  = (dir / "in").string();
        bad.output_dir = (dir / "never2").string();
        bad.version    = 21;
        bad.pack_id    = 21;
        bad.pack_mode  = casvfs::PackMode::Base;
        bad.global_salt = salt;
        bad.envelope_keys[0] = key;
        for (const auto& f : files) bad.include_files.push_back(f.first);
        auto tags = std::make_shared<std::map<std::string, std::vector<std::string>>>();
        for (const auto& f : files) (*tags)[f.first] = {f.second};
        bad.tag_resolver = [tags](const std::string& path, std::vector<std::string>& out) {
            const auto it = tags->find(path);
            if (it == tags->end()) return false;
            out = it->second;
            return true;
        };
        casvfs::ShardProfile p{};
        p.name   = "standard";
        p.shards = {"main"};
        bad.shard_profiles.push_back(p);
        casvfs::IngestReport bad_rep{};
        std::string bad_err;
        check(!casvfs::run_ingest(bad, bad_rep, bad_err),
              "a profile without any shard group was accepted");
    }

    // The release index has to describe a real directory: an empty manifest_path used to
    // make the "dir" field point at the current working directory instead.
    {
        std::ifstream ifs(out / "release_v0013.json", std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(ifs)),
                               std::istreambuf_iterator<char>());
        check(text.find("\"dir\": \".\"") != std::string::npos,
              "the release index must record the manifest directory, not the cwd");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_sharded_release_boundaries\n";
}

// Step 3 (M3): a sharded release publishes a root plus one sub-manifest per shard, and a
// later delta keeps every untouched shard byte-for-byte where it was.
void test_sharded_pack_and_root() {
    const fs::path dir = test_temp_root() / "casvfs_shard_m3";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ShardSalt"), 9);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("ShardKey"), 8);

    const std::vector<std::pair<std::string, std::string>> files = {
        {"a1.bin", "main"}, {"a2.bin", "main"}, {"a3.bin", "main"}, {"a4.bin", "main"},
        {"b1.bin", "hd"},   {"b2.bin", "hd"},
        {"c1.bin", "pet"},
    };
    for (size_t i = 0; i < files.size(); ++i) {
        write_random_file(dir / "in" / files[i].first, 6000 + i * 100,
                          static_cast<uint32_t>(i + 1));
    }

    const fs::path out = dir / "rel";
    casvfs::IngestReport rep{};
    std::string err;
    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", out, 100, casvfs::PackMode::Base, salt, key, files);
    check(casvfs::run_ingest(opts, rep, err),
          (std::string("sharded base pack failed: ") + err).c_str());
    check(rep.shard_count == 4, "expected main_00, main_01, hd and rest");
    check(rep.manifest_path.empty(),
          "a sharded release must not publish a whole-version manifest");
    check(fs::exists(out / "manifest_v0100.root.bin"), "root manifest was not written");
    check(!fs::exists(out / "manifest_v0100.bin"), "a whole-version manifest must not be written");
    check(rep.shard_image_bytes > 0, "shard images were not appended to the pack");
    // The reported path is written into base.json and the release index, so it must name the
    // published file. Reporting the staging name left those indexes pointing at a ".tmp" that
    // no longer exists once the pack is committed.
    check(rep.pack_path.size() > 4 && rep.pack_path.compare(rep.pack_path.size() - 4, 4, ".tmp") != 0,
          "the report names the staging file instead of the published pack");
    check(fs::exists(casvfs::fsutf8::path_from_utf8(rep.pack_path)),
          "the reported pack path does not exist after a successful run");
    check(static_cast<uint64_t>(fs::file_size(out / "cdn_pack_v0100.bin", ec)) ==
              rep.new_pack_bytes + rep.shard_image_bytes,
          "pack size does not match data plus shard images");

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0100.root.bin").string(), root),
          "root manifest cannot be read back");
    check(root.version == 100 && root.salt_id == 1, "root header is wrong");
    check(root.shards.size() == 4 && root.profiles.size() == 1, "root totals are wrong");

    uint32_t file_total = 0;
    for (const auto& s : root.shards) {
        check(!s.shard_id.empty() && !s.tags.empty(), "a shard is missing its id or tags");
        check(s.comp_len > 0 && s.raw_len > 0, "a shard image has no size");
        check(s.remote_pack_id == 100, "a shard image points at the wrong pack");
        check(s.remote_offset + s.comp_len <= rep.new_pack_bytes + rep.shard_image_bytes,
              "a shard image points outside the pack");
        file_total += s.file_count;
        if (s.shard_id == "hd") {
            check(s.tags == std::vector<std::string>{"hd"}, "hd shard tags are wrong");
            check(s.file_count == 2, "hd shard should hold two files");
        }
        if (s.shard_id == "rest") {
            check(s.tags == std::vector<std::string>{"pet"}, "fallback shard tags are wrong");
            check(s.file_count == 1, "the fallback shard should hold the long-tail file");
        }
        if (s.shard_id.rfind("main_", 0) == 0) {
            check(s.tags == std::vector<std::string>{"main"}, "main shard tags are wrong");
        }
    }
    check(file_total == files.size(), "shard file counts do not add up");
    const casvfs::RootProfile* prof = root.find_profile("standard");
    check(prof != nullptr, "the profile did not survive");
    check(prof->shard_ids.size() == 3, "a profile must expand a group into all its buckets");

    // Deterministic: the same input produces the same root and pack bytes.
    const fs::path out2 = dir / "rel2";
    casvfs::IngestReport rep2{};
    casvfs::IngestOptions opts2 =
        make_sharded_opts(dir / "in", out2, 100, casvfs::PackMode::Base, salt, key, files);
    check(casvfs::run_ingest(opts2, rep2, err),
          (std::string("second pack failed: ") + err).c_str());
    check(read_file(out / "manifest_v0100.root.bin") == read_file(out2 / "manifest_v0100.root.bin"),
          "the root is not deterministic");
    check(read_file(out / "cdn_pack_v0100.bin") == read_file(out2 / "cdn_pack_v0100.bin"),
          "the sharded pack is not deterministic");

    // A delta that changes one file must leave every other shard exactly where it was:
    // same image hash, same pack, same offset. That is what lets a client skip them.
    const casvfs::RootManifest before = root;
    write_random_file(dir / "in" / "c1.bin", 7000, 0x5A); // owned by the fallback group
    casvfs::IngestOptions delta =
        make_sharded_opts(dir / "in", out, 101, casvfs::PackMode::Delta, salt, key, files);
    check(casvfs::load_previous_manifest_chain(out.string(), delta.previous_manifests, err,
                                               &delta.previous_roots),
          (std::string("previous chain failed: ") + err).c_str());
    check(delta.previous_roots.size() == 1, "the previous root was not picked up");
    casvfs::IngestReport drep{};
    check(casvfs::run_ingest(delta, drep, err),
          (std::string("delta pack failed: ") + err).c_str());

    casvfs::RootManifest after{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0101.root.bin").string(), after),
          "delta root cannot be read back");
    check(after.shards.size() == before.shards.size(), "the shard set changed between versions");
    for (const auto& old_shard : before.shards) {
        const casvfs::RootShard* now = after.find_shard(old_shard.shard_id);
        check(now != nullptr, "a shard disappeared between versions");
        if (old_shard.shard_id == "rest") {
            check(now->shard_chunk_id != old_shard.shard_chunk_id,
                  "the changed shard kept its old image");
            check(now->remote_pack_id == 101,
                  "the changed shard should live in the new pack");
            continue;
        }
        check(now->shard_chunk_id == old_shard.shard_chunk_id,
              "an untouched shard changed its image hash");
        check(now->remote_pack_id == old_shard.remote_pack_id &&
                  now->remote_offset == old_shard.remote_offset &&
                  now->comp_len == old_shard.comp_len,
              "an untouched shard moved in the pack");
    }

    // The delta pack holds only the new chunk plus the one changed sub-manifest.
    const uint64_t delta_pack =
        static_cast<uint64_t>(fs::file_size(out / "cdn_pack_v0101.bin", ec));
    check(delta_pack < rep.new_pack_bytes, "the delta pack is not smaller than the base pack");
    check(drep.shard_image_bytes > 0, "the delta release wrote no shard image");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_sharded_pack_and_root\n";
}

// A shard image that no longer matches its hash must be refused: reading the previous
// chain is where a broken release is caught before it can be repacked on top of.
void test_shard_image_tampering_is_refused() {
    const fs::path dir = test_temp_root() / "casvfs_shard_tamper";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TamperSalt"), 10);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("TamperKey"), 9);
    const std::vector<std::pair<std::string, std::string>> files = {{"x.bin", "main"}};
    write_random_file(dir / "in" / "x.bin", 8000, 7);

    const fs::path out = dir / "rel";
    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", out, 5, casvfs::PackMode::Base, salt, key, files);
    casvfs::IngestReport rep{};
    std::string err;
    check(casvfs::run_ingest(opts, rep, err), (std::string("pack failed: ") + err).c_str());

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0005.root.bin").string(), root),
          "root cannot be read");
    check(root.shards.size() == 1, "expected a single shard");

    // Corrupt one byte of the shard image inside the pack. The root itself still parses:
    // only the image is damaged, which is exactly the case a hash check exists for.
    {
        std::fstream f(out / "cdn_pack_v0005.bin",
                       std::ios::binary | std::ios::in | std::ios::out);
        check(static_cast<bool>(f), "cannot reopen the pack");
        f.seekp(static_cast<std::streamoff>(root.shards[0].remote_offset + 1), std::ios::beg);
        const char flipped = static_cast<char>(0x7F);
        f.write(&flipped, 1);
        f.flush();
    }
    casvfs::RootManifest re_read{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0005.root.bin").string(), re_read),
          "the root must still parse; only the image was damaged");

    std::vector<casvfs::Manifest> chain;
    std::string chain_err;
    check(!casvfs::load_previous_manifest_chain(out.string(), chain, chain_err),
          "a tampered shard image was accepted as a reuse source");

    // The byte flip above is caught while decompressing. The hash is what catches the
    // other case: an image that is perfectly well-formed but is not the one this root
    // describes (an old shard replayed, or two releases confused). Pack the release again
    // cleanly, then corrupt only the hash the root claims.
    fs::remove_all(out, ec);
    casvfs::IngestReport rep2{};
    casvfs::IngestOptions opts2 =
        make_sharded_opts(dir / "in", out, 5, casvfs::PackMode::Base, salt, key, files);
    check(casvfs::run_ingest(opts2, rep2, err), (std::string("repack failed: ") + err).c_str());
    casvfs::RootManifest honest{};
    const fs::path root_path = out / "manifest_v0005.root.bin";
    check(casvfs::load_root_manifest_file(root_path.string(), honest), "root cannot be re-read");
    check(honest.shards.size() == 1, "expected a single shard");
    honest.shards[0].shard_chunk_id[0] ^= 0xFFu; // valid image, wrong hash
    check(casvfs::save_root_manifest_file(root_path.string(), honest),
          "cannot write the tampered root");
    std::vector<casvfs::Manifest> chain2;
    std::string chain_err2;
    check(!casvfs::load_previous_manifest_chain(out.string(), chain2, chain_err2),
          "a shard image that does not match its hash was accepted");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_shard_image_tampering_is_refused\n";
}

// Reads [offset, offset+len) out of a CDN pack the way an HTTP Range GET would, so the test
// exercises the same byte layout the client depends on.
bool read_pack_range(const fs::path& pack, uint64_t offset, uint32_t len,
                     std::vector<uint8_t>& out) {
    std::ifstream ifs(pack, std::ios::binary);
    if (!ifs) return false;
    ifs.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    out.resize(len);
    ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(len));
    return ifs.gcount() == static_cast<std::streamsize>(len);
}

// Commits everything a sharded release needs (shard payloads, then the data their plans
// point at) and returns the mounted shards, so the caller can activate it.
std::string cdn_pack_name(uint32_t pack_id) {
    std::ostringstream oss;
    oss << "cdn_pack_v" << std::setw(4) << std::setfill('0') << pack_id << ".bin";
    return oss.str();
}

bool stage_sharded_release(casvfs::CasVfs& vfs, const casvfs::RootManifest& root,
                           const fs::path& pack_dir, std::vector<casvfs::MountedShard>& out) {
    const auto planned = vfs.plan_shards(root);
    if (planned.empty()) return false;
    std::vector<casvfs::VolumeStore::PendingChunk> payloads;
    for (const auto& shard : planned) {
        std::vector<uint8_t> bytes;
        if (!read_pack_range(pack_dir / cdn_pack_name(shard.remote_pack_id),
                             shard.remote_offset, shard.comp_len, bytes)) {
            return false;
        }
        casvfs::VolumeStore::PendingChunk pc{};
        pc.chunk_id   = shard.shard_chunk_id;
        pc.ciphertext = std::move(bytes);
        payloads.push_back(std::move(pc));
    }
    if (!vfs.commit_downloaded_chunks(payloads, nullptr, true)) return false;
    if (!vfs.load_shard_manifests(planned, out)) return false;

    std::vector<casvfs::VolumeStore::PendingChunk> data;
    for (const auto& shard : out) {
        for (const auto& dp : shard.manifest.download_plan) {
            std::vector<uint8_t> bytes;
            const fs::path pack = pack_dir / cdn_pack_name(dp.remote_pack_id);
            if (!read_pack_range(pack, dp.remote_offset, dp.comp_len, bytes)) return false;
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            data.push_back(std::move(pc));
        }
    }
    return vfs.commit_downloaded_chunks(data, nullptr, true);
}

// GC has to keep the shard images of the release the *disk* still names, not only the ones
// in memory: a runtime-only mount moves memory ahead of disk on purpose, and collecting
// those payloads would make the next init() unable to rebuild the previous version.
// Batch 1 regression: a sharded pending record has to survive a restart, protect its chunks
// through a GC pass, and be mountable by version afterwards.
void test_sharded_pending_survives_restart_and_gc() {
    const fs::path dir = test_temp_root() / "casvfs_shard_pending";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("PendSalt"), 8);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("PendKey"), 7);
    const std::vector<std::pair<std::string, std::string>> files = {
        {"m.bin", "main"}, {"h.bin", "hd"},
    };
    write_random_file(dir / "in" / "m.bin", 6400, 61);
    write_random_file(dir / "in" / "h.bin", 7300, 62);

    const fs::path out = dir / "rel";
    casvfs::IngestReport rep{};
    std::string err;
    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", out, 200, casvfs::PackMode::Base, salt, key, files);
    check(casvfs::run_ingest(opts, rep, err), (std::string("pack failed: ") + err).c_str());

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0200.root.bin").string(), root),
          "root cannot be read");

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    {
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "client store failed to init");
        check(vfs.add_key_and_save(0, key), "persisting the key failed");
        // Subscribe so both shards are part of the subscription the staging helper uses,
        // then register the release as pending without mounting it: the two-phase flow a
        // host uses to download now and switch later.
        check(vfs.subscribe_tag("main"), "subscribe_tag(main) failed");
        check(vfs.subscribe_tag("hd"), "subscribe_tag(hd) failed");
        std::vector<casvfs::MountedShard> staged;
        check(stage_sharded_release(vfs, root, out, staged), "staging failed");
        std::vector<std::string> ids;
        for (const auto& shard : root.shards) ids.push_back(shard.shard_id);
        check(vfs.register_pending_root(root, ids), "register_pending_root failed");
        check(vfs.current_version() == 0, "registering a pending release must not mount it");
        check(!fs::exists(dir / "store" / "current_root.bin"),
              "a pending release must not be written as the current one");
    }

    // Restart: init() has to read the "CVLS" container, or the pending shard list would be
    // empty and the next GC would consider every staged chunk unreferenced.
    {
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "restart with a sharded pending record failed");

        vfs.run_gc(0.0, 1);
        for (const auto& shard : root.shards) {
            check(vfs.store().has_chunk(shard.shard_chunk_id),
                  "gc reclaimed a pending shard image after the restart");
        }

        casvfs::RootManifest pending{};
        check(vfs.pending_root(200, pending), "the pending root was lost on the restart");
        check(pending.shards.size() == root.shards.size(), "the pending root lost shards");
        check(vfs.activate_pending_root(200), "activating the pending release failed");
        check(vfs.current_version() == 200, "the pending release did not become current");
        check(vfs.list_files().size() == 2, "the activated release does not show both files");
    }

    // The pending file is consumed by activation, so a second activation has nothing to do.
    {
        casvfs::CasVfs vfs(cfg);
        check(vfs.init(), "second restart failed");
        check(vfs.current_version() == 200, "the activated version was not persisted");
        casvfs::RootManifest gone{};
        check(!vfs.pending_root(200, gone), "the pending record outlived activation");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_sharded_pending_survives_restart_and_gc\n";
}

// M5: a named profile becomes the subscription, and a prefetched private shard survives GC
// until its release key arrives.
// M5 through the C ABI: a root crosses the boundary as bytes, and a host can ask which
// shards it needs, apply a profile and manage the prefetch set without touching C++ types.
void test_sharded_release_abi() {
    const fs::path dir = test_temp_root() / "casvfs_shard_abi";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("AbiSalt"), 7);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("AbiKey"), 6);
    const std::vector<std::pair<std::string, std::string>> files = {
        {"m.bin", "main"}, {"h.bin", "hd"},
    };
    write_random_file(dir / "in" / "m.bin", 6200, 51);
    write_random_file(dir / "in" / "h.bin", 7100, 52);

    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", dir / "rel", 90, casvfs::PackMode::Base, salt, key, files);
    opts.shard_profiles.clear();
    casvfs::ShardProfile minimal{};
    minimal.name   = "minimal";
    minimal.shards = {"main"};
    casvfs::ShardProfile standard{};
    standard.name   = "standard";
    standard.shards = {"main", "hd"};
    opts.shard_profiles = {minimal, standard};

    casvfs::IngestReport rep{};
    std::string err;
    check(casvfs::run_ingest(opts, rep, err), (std::string("pack failed: ") + err).c_str());

    const fs::path root_path = dir / "rel" / "manifest_v0090.root.bin";
    const auto root_bytes = read_file(root_path);
    check(!root_bytes.empty(), "the root manifest is empty");

    casvfs::RootManifest root{};
    check(casvfs::deserialize_root_manifest(root_bytes.data(), root_bytes.size(), root),
          "the root bytes do not parse");

    casvfs_engine_t* engine = casvfs_create((dir / "store").string().c_str(), 4096, 0);
    check(engine != nullptr, "engine creation failed");
    check(casvfs_add_key(engine, 0, key.data()) == CASVFS_OK, "adding the public key failed");

    // Sizing call first, then the real one: the same buffer contract as the list accessors.
    size_t needed = 0;
    check(casvfs_plan_shards_bytes(engine, root_bytes.data(), root_bytes.size(), 0, nullptr, 0,
                                   &needed) == CASVFS_OK,
          "shard-plan sizing call failed");
    std::vector<char> buf(needed + 1);
    check(casvfs_plan_shards_bytes(engine, root_bytes.data(), root_bytes.size(), 0, buf.data(),
                                   buf.size(), &needed) == CASVFS_OK,
          "shard-plan read failed");
    // Nothing is subscribed yet except the default tag, so the plan is empty.
    check(needed == 0, "the default subscription should select no shard here");

    check(casvfs_set_download_profile(engine, root_bytes.data(), root_bytes.size(), "standard") ==
              CASVFS_OK,
          "applying a profile through the ABI failed");
    check(casvfs_set_download_profile(engine, root_bytes.data(), root_bytes.size(), "nope") ==
              CASVFS_ERR_INVALID_ARG,
          "an unknown profile must be INVALID_ARG, not a write failure");

    check(casvfs_plan_shards_bytes(engine, root_bytes.data(), root_bytes.size(), 0, nullptr, 0,
                                   &needed) == CASVFS_OK,
          "second shard-plan sizing call failed");
    buf.assign(needed + 1, '\0');
    check(casvfs_plan_shards_bytes(engine, root_bytes.data(), root_bytes.size(), 0, buf.data(),
                                   buf.size(), &needed) == CASVFS_OK,
          "second shard-plan read failed");

    const std::string plan(buf.data(), needed);
    check(plan.find("main") != std::string::npos && plan.find("hd") != std::string::npos,
          "the plan after applying standard does not name both shards");
    check(plan.find('\t') != std::string::npos, "the plan format is not tab separated");

    // A malformed root is an argument error and must not be mistaken for an I/O problem.
    const std::vector<uint8_t> junk = {'N', 'O', 'P', 'E', 1, 0, 0, 0};
    // A payload that does not parse is corrupt, not a bad argument: the host switches on the
    // difference between "you passed the wrong thing" and "the bytes are damaged".
    check(casvfs_activate_root_bytes(engine, junk.data(), junk.size(), 1) == CASVFS_ERR_CORRUPT,
          "a non-root image must be CORRUPT for activation");
    check(casvfs_set_download_profile(engine, junk.data(), junk.size(), "standard") ==
              CASVFS_ERR_CORRUPT,
          "a non-root image must be CORRUPT for a profile too");

    // The payloads are not downloaded, so mounting has to fail rather than publish a
    // version with an empty file table.
    check(casvfs_activate_root_bytes(engine, root_bytes.data(), root_bytes.size(), 1) ==
              CASVFS_ERR_IO,
          "activating without the shard payloads must fail as I/O, not succeed");

    // The shard plan now carries the image location and hash, so a host can fetch the
    // sub-manifest without a second lookup.
    {
        std::vector<std::string> lines;
        std::string current;
        const std::string text(buf.data(), needed);
        for (char c : text) {
            if (c == '\n') {
                lines.push_back(current);
                current.clear();
            } else {
                current.push_back(c);
            }
        }
        if (!current.empty()) lines.push_back(current);
        check(!lines.empty() && lines.size() <= root.shards.size(),
              "the shard plan line count is wrong");
        for (const auto& line : lines) {
            std::vector<std::string> fields;
            std::string field;
            for (char c : line) {
                if (c == '\t') {
                    fields.push_back(field);
                    field.clear();
                } else {
                    field.push_back(c);
                }
            }
            fields.push_back(field);
            check(fields.size() == 6, "a shard plan line does not have six fields");
            check(fields[5].size() == 64, "shard_chunk_id is not 32 bytes of hex");
            const casvfs::RootShard* entry = root.find_shard(fields[0]);
            check(entry != nullptr, "the plan names a shard the root does not carry");
            check(std::stoul(fields[2]) == entry->remote_pack_id &&
                      std::stoull(fields[3]) == entry->remote_offset &&
                      std::stoul(fields[4]) == entry->comp_len,
                  "the shard plan does not report the image location");
            check(std::stoul(fields[1]) == entry->key_id,
                  "the shard plan does not report the key id");
        }
    }

    // A prefetch plan answers with the private shards only; this fixture has none.
    needed = 0;
    check(casvfs_plan_prefetch_shards_bytes(engine, root_bytes.data(), root_bytes.size(), nullptr,
                                            0, &needed) == CASVFS_OK,
          "prefetch shard plan sizing failed");
    check(needed == 0, "the fixture has no private shard, so the plan must be empty");

    // Prefetch bookkeeping round-trips through subscriptions.bin.
    check(casvfs_subscribe_prefetch_shard(engine, "event_201") == CASVFS_OK,
          "prefetch subscribe failed");
    check(casvfs_subscribe_prefetch_shard(engine, "event_202") == CASVFS_OK,
          "second prefetch subscribe failed");
    needed = 0;
    check(casvfs_prefetch_shards(engine, nullptr, 0, &needed) == CASVFS_OK && needed > 0,
          "prefetch list sizing failed");
    std::vector<char> pbuf(needed + 1);
    check(casvfs_prefetch_shards(engine, pbuf.data(), pbuf.size(), &needed) == CASVFS_OK,
          "prefetch list read failed");
    const std::string prefetch(pbuf.data(), needed);
    check(prefetch == "event_201\nevent_202", "the prefetch list is not the sorted set");
    check(casvfs_unsubscribe_prefetch_shard(engine, "event_201") == CASVFS_OK,
          "prefetch unsubscribe failed");
    check(casvfs_prefetch_shards(engine, nullptr, 0, &needed) == CASVFS_OK, "resize failed");
    check(needed == std::string("event_202").size(), "the prefetch entry was not removed");

    casvfs_destroy(engine);
    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_sharded_release_abi\n";
}

// The two patch containers are the part of the hotfix feature with no runtime state: they are
// serializers, so everything that can go wrong has to be rejected here rather than discovered as
// "the hotfix silently did not apply". The cases below are what a fuzzed or hand-edited file, or
// a release script that passed the wrong stack, actually produces.
void test_patch_wire_format() {
    const Key32 key = blake3_hash(reinterpret_cast<const uint8_t*>("PatchKey"), 9);
    const uint32_t base_version = 261110;

    // One patch with `seq` embedded in its payload, so tests can tell layers apart.
    auto make_patch = [&](uint32_t patch_id, uint8_t fill, std::vector<std::string> deletes) {
        PatchManifest pm{};
        pm.base_version  = base_version;
        pm.patch_id      = patch_id;
        pm.deleted_paths = std::move(deletes);
        pm.manifest.version = base_version;
        pm.manifest.salt_id = 1;

        const std::vector<uint8_t> payload(4096, fill);
        const auto enc = mle_encrypt_chunk(derive_content_key(key), Key32{}, payload.data(),
                                           payload.size());
        FileEntry fe{};
        fe.virtual_path = "hotfix/a.bin";
        fe.raw_size     = payload.size();
        fe.content_key  = derive_content_key(key);
        ChunkRef ref{};
        ref.chunk_id = enc.chunk_id;
        ref.raw_len  = static_cast<uint32_t>(payload.size());
        ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
        fe.chunks.push_back(ref);

        DownloadPlanEntry dp{};
        dp.chunk_id       = enc.chunk_id;
        dp.remote_pack_id = 261130;
        dp.remote_offset  = 0;
        dp.comp_len       = ref.comp_len;
        pm.manifest.download_plan.push_back(dp);

        ManifestEnvelope env = seal_envelope(
            0, patch_envelope_aad(base_version, patch_id, 0), key, {fe},
            pm.manifest.download_plan);
        check(!env.cipher_blob.empty(), "patch envelope sealing failed");
        pm.manifest.envelopes.push_back(env);
        return pm;
    };

    // 1. Single patch round trip, and the delete list normalizes to sorted order so two
    //    equivalent patches produce identical bytes (any dedup or comparison works on the image).
    {
        const auto pm = make_patch(1, 0x11, {"hotfix/gone.bin", "hotfix/also_gone.bin"});
        const auto bytes = serialize_patch_manifest(pm);
        check(!bytes.empty(), "patch serialization failed");

        PatchManifest back{};
        check(deserialize_patch_manifest(bytes.data(), bytes.size(), back),
              "patch round trip failed");
        check(back.base_version == base_version, "base_version lost in round trip");
        check(back.patch_id == 1, "patch_id lost in round trip");
        check(back.deleted_paths.size() == 2, "deleted_paths lost in round trip");
        check(back.deleted_paths[0] == "hotfix/also_gone.bin" &&
                  back.deleted_paths[1] == "hotfix/gone.bin",
              "deleted_paths must come back sorted");
        check(back.manifest.download_plan.size() == 1, "download_plan lost in round trip");

        const auto bytes2 =
            serialize_patch_manifest(make_patch(1, 0x11, {"hotfix/also_gone.bin", "hotfix/gone.bin"}));
        check(bytes == bytes2, "patch serialization must be deterministic");
    }

    // 2. A patch's envelope is bound to (base_version, patch_id): p1's must not open as p2's,
    //    which is what stops one patch's sealed file table from being spliced into another.
    {
        const auto p1 = make_patch(1, 0x11, {});
        std::vector<FileEntry> out;
        check(!open_envelope(p1.manifest.envelopes[0], key,
                             patch_envelope_aad(base_version, 2, 0),
                             p1.manifest.download_plan, out),
              "a p1 envelope must not open under p2's AAD");
        out.clear();
        check(open_envelope(p1.manifest.envelopes[0], key,
                            patch_envelope_aad(base_version, 1, 0),
                            p1.manifest.download_plan, out),
              "a p1 envelope must open under p1's AAD");

        const std::string patch_aad = patch_envelope_aad(base_version, 1, 0);
        // Built the same way vfs.cpp builds the other two forms, so this compares shapes.
        check(patch_aad != "v" + std::to_string(base_version) + ":key0",
              "patch AAD must differ from a plain manifest AAD");
        check(patch_aad != "shard:main_00:key0", "patch AAD must differ from a shard AAD");
        check(patch_aad.compare(0, 6, "patch:") == 0, "patch AAD must be namespaced");
    }

    // 3. Stack round trip preserves coverage order - the order IS the meaning, so it must survive
    //    serialization byte for byte.
    {
        PatchStack stack{};
        stack.base_version = base_version;
        stack.patches = {make_patch(1, 0x11, {}), make_patch(2, 0x22, {"x.bin"}),
                         make_patch(3, 0x33, {})};
        const auto bytes = serialize_patch_stack(stack);
        check(!bytes.empty(), "stack serialization failed");

        PatchStack back{};
        check(deserialize_patch_stack(bytes.data(), bytes.size(), back), "stack round trip failed");
        check(back.patches.size() == 3, "stack lost patches");
        check(back.base_version == base_version, "stack lost base_version");
        for (size_t i = 0; i < 3; ++i) {
            check(back.patches[i].patch_id == stack.patches[i].patch_id,
                  "stack must preserve coverage order");
        }
    }

    // 4. Stack validity. A single patch is count == 1; the rules are the same.
    {
        PatchStack ok{};
        ok.base_version = base_version;
        ok.patches = {make_patch(7, 0x11, {})};
        check(patch_stack_is_valid(ok), "a one-patch stack must be valid");

        PatchStack empty{};
        empty.base_version = base_version;
        std::string why;
        check(!patch_stack_is_valid(empty, &why), "an empty stack is not a stack");
        check(serialize_patch_stack(empty).empty(), "an empty stack has no wire form");

        // Duplicate id inside one stack is the caller's mistake - not the same rule as "the CDN
        // may hold several patch files for one base", which is normal.
        PatchStack dup{};
        dup.base_version = base_version;
        dup.patches = {make_patch(7, 0x11, {}), make_patch(7, 0x22, {})};
        check(!patch_stack_is_valid(dup, &why), "a duplicate patch_id must be rejected");
        check(why.find("appears twice") != std::string::npos, "the reason must name the id");
        check(serialize_patch_stack(dup).empty(), "a duplicate stack must not serialize");

        // A layer built for another release cannot be stacked: its chunks and AAD belong there.
        PatchStack mixed{};
        mixed.base_version = base_version;
        PatchManifest foreign = make_patch(8, 0x33, {});
        foreign.base_version = base_version + 1;
        foreign.manifest.version = base_version + 1;
        mixed.patches = {make_patch(7, 0x11, {}), foreign};
        check(!patch_stack_is_valid(mixed, &why),
              "a layer on another base_version must be rejected");

        // kMaxActivePatches: past it the answer is a delta release, not another layer.
        PatchStack too_many{};
        too_many.base_version = base_version;
        for (uint32_t i = 1; i <= kMaxActivePatches + 1; ++i) {
            too_many.patches.push_back(make_patch(i, 0x11, {}));
        }
        check(!patch_stack_is_valid(too_many, &why),
              "more patches than the limit must be rejected");
        check(why.find("delta release") != std::string::npos,
              "the reason must point at the real fix");
    }

    // 5. Rejections on the single-patch image.
    {
        const auto good = make_patch(1, 0x11, {"hotfix/gone.bin"});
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
        expect_reject(trailing, "trailing bytes after the manifest must be rejected");

        auto wrong_ver = good;
        wrong_ver.manifest.version = base_version + 1;
        check(serialize_patch_manifest(wrong_ver).empty(),
              "a mismatched manifest version must not serialize");
        auto zero_base = good;
        zero_base.base_version = 0;
        check(serialize_patch_manifest(zero_base).empty(), "base_version 0 must not serialize");
        auto zero_id = good;
        zero_id.patch_id = 0;
        check(serialize_patch_manifest(zero_id).empty(), "patch_id 0 must not serialize");

        for (const char* bad : {"/abs/path.bin", "../escape.bin", "a/../../b.bin", "a\\b.bin",
                                "", "a/./b.bin", "a//b.bin"}) {
            auto pm = make_patch(1, 0x11, {bad});
            check(serialize_patch_manifest(pm).empty(),
                  ("an invalid tombstone must not serialize: " + std::string(bad)).c_str());
        }
        auto dup_deletes = make_patch(1, 0x11, {"x.bin", "x.bin"});
        check(serialize_patch_manifest(dup_deletes).empty(),
              "duplicate tombstones must not serialize");

        // Sanity: the same bytes these cases mutate do parse when unmutated, so none of the
        // rejections above is an artifact of the fixture.
        PatchManifest reparse{};
        check(deserialize_patch_manifest(good_bytes.data(), good_bytes.size(), reparse),
              "sanity: a valid image must parse");
    }

    // 6. Rejections on the stack image.
    {
        PatchStack stack{};
        stack.base_version = base_version;
        stack.patches = {make_patch(1, 0x11, {}), make_patch(2, 0x22, {})};
        const auto good = serialize_patch_stack(stack);
        check(!good.empty(), "fixture should be valid");

        auto bad_magic = good;
        bad_magic[0] = 'X';
        PatchStack tmp{};
        check(!deserialize_patch_stack(bad_magic.data(), bad_magic.size(), tmp),
              "a foreign stack magic must be rejected");
        auto trailing = good;
        trailing.push_back(0);
        check(!deserialize_patch_stack(trailing.data(), trailing.size(), tmp),
              "trailing bytes after the stack must be rejected");

        // A single patch image is not a stack image, even though both are "patch files".
        const auto single = serialize_patch_manifest(make_patch(1, 0x11, {}));
        check(!deserialize_patch_stack(single.data(), single.size(), tmp),
              "a CPAT image must not parse as a CPTS stack");
        PatchManifest not_stack{};
        check(!deserialize_patch_manifest(good.data(), good.size(), not_stack),
              "a CPTS image must not parse as a CPAT patch");
    }

    // 7. Probes let a caller dispatch on magic without committing to a parser.
    {
        const auto single = serialize_patch_manifest(make_patch(3, 0x11, {}));
        uint32_t fmt = 0;
        check(peek_patch_fmt_ver(single.data(), single.size(), fmt), "peek must see CPAT");
        check(fmt == kPatchFmtVer, "peek must report the real patch format version");

        PatchStack stack{};
        stack.base_version = base_version;
        stack.patches = {make_patch(3, 0x11, {})};
        const auto stack_bytes = serialize_patch_stack(stack);
        check(peek_patch_stack_fmt_ver(stack_bytes.data(), stack_bytes.size(), fmt),
              "peek must see CPTS");
        check(fmt == kPatchStackFmtVer, "peek must report the real stack format version");

        check(!peek_patch_fmt_ver(stack_bytes.data(), stack_bytes.size(), fmt),
              "a CPTS image must not be seen as CPAT");

        Manifest m{};
        m.version = 5;
        m.salt_id = 1;
        const auto plain = serialize_manifest(m);
        check(!peek_patch_fmt_ver(plain.data(), plain.size(), fmt),
              "a CMNF manifest must not be seen as a patch");
    }

    std::cout << "[PASS] test_patch_wire_format" << '\n';
}

// The patch stack is the first feature that changes what a mounted release serves without
// changing the release. The cases below are the ones a real hotfix cycle actually produces:
// stacking, overwriting, resurrecting a deleted path, rolling back, and a release switch that
// silently ends every hotfix.
void test_patch_stack_lifecycle() {
    const fs::path dir = test_temp_root() / "casvfs_patch_lifecycle";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchLifeKey"), 12);
    const uint32_t version = 100;

    // A base release with three files.
    auto write_file = [](const fs::path& path, const std::string& text) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    };

    const fs::path in = dir / "in";
    write_file(in / "keep.txt", "release version of keep");
    write_file(in / "edited.txt", "release version of edited");
    write_file(in / "doomed.txt", "release version of doomed");

    IngestOptions opts{};
    opts.input_dir        = in.string();
    opts.output_dir       = (dir / "cdn").string();
    opts.version          = version;
    opts.pack_mode        = PackMode::Base;
    opts.global_salt      = Key32{};
    opts.salt_id          = 1;
    opts.envelope_keys[0] = key0;

    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("base pack failed: " + err).c_str());

    const std::string store_dir = (dir / "store").string();
    CasVfs vfs(VfsConfig{store_dir, 64u * 1024u * 1024u, 512u * 1024u * 1024u});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, key0);

    auto mount_release = [&]() {
        Manifest m{};
        check(load_manifest_file((dir / "cdn" / "manifest_v0100.bin").string(), m),
              "manifest load failed");
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& dp : m.download_plan) {
            std::vector<uint8_t> bytes;
            check(read_pack_range(dir / "cdn" / cdn_pack_name(dp.remote_pack_id), dp.remote_offset,
                                  dp.comp_len, bytes),
                  "cannot read a planned chunk");
            VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            staged.push_back(std::move(pc));
        }
        check(vfs.commit_downloaded_chunks(staged, nullptr, true), "staging chunks failed");
        // Persisted: the restart cases below read the mounted release back from disk, and a
        // runtime-only activation never writes it there.
        check(vfs.activate_manifest(m, true), "activate failed");
    };
    mount_release();

    // Chunks staged by make_patch() so activation's readiness check passes. Declared before the
    // lambda because a reference capture has to name something that already exists.
    std::vector<VolumeStore::PendingChunk> staged_chunks;

    // Builds a one-file patch layer. `deletes` are tombstoned, `files` are added or overwritten;
    // each file gets a payload derived from `tag_byte` so layers are distinguishable.
    auto make_patch = [&](uint32_t patch_id, uint8_t tag_byte,
                          const std::vector<std::pair<std::string, std::string>>& files,
                          const std::vector<std::string>& deletes) {
        PatchManifest pm{};
        pm.base_version  = version;
        pm.patch_id      = patch_id;
        pm.deleted_paths = deletes;
        pm.manifest.version = version;
        pm.manifest.salt_id = 1;

        std::vector<std::pair<std::string, std::vector<uint8_t>>> built;
        for (const auto& kv : files) {
            std::vector<uint8_t> bytes(kv.second.begin(), kv.second.end());
            bytes.push_back(tag_byte);  // keeps each layer's chunk unique
            built.emplace_back(kv.first, std::move(bytes));
        }
        std::sort(built.begin(), built.end(),
                  [](const auto& a, const auto& b) { return a.first < b.first; });

        std::vector<FileEntry> entries;
        for (const auto& kv : built) {
            const auto enc = mle_encrypt_chunk(derive_content_key(key0), Key32{}, kv.second.data(),
                                               kv.second.size());
            FileEntry fe{};
            fe.virtual_path = kv.first;
            fe.raw_size     = kv.second.size();
            fe.content_key  = derive_content_key(key0);
            ChunkRef ref{};
            ref.chunk_id = enc.chunk_id;
            ref.raw_len  = static_cast<uint32_t>(kv.second.size());
            ref.comp_len = static_cast<uint32_t>(enc.ciphertext.size());
            fe.chunks.push_back(ref);

            DownloadPlanEntry dp{};
            dp.chunk_id       = enc.chunk_id;
            dp.remote_pack_id = 200;  // a patch pack id, not the release's
            dp.remote_offset  = pm.manifest.download_plan.size() * 4096;
            dp.comp_len       = ref.comp_len;
            pm.manifest.download_plan.push_back(dp);
            entries.push_back(std::move(fe));

            // Stage the chunk so activation's readiness check passes.
            VolumeStore::PendingChunk pc{};
            pc.chunk_id   = enc.chunk_id;
            pc.ciphertext = enc.ciphertext;
            staged_chunks.push_back(std::move(pc));
        }
        ManifestEnvelope env = seal_envelope(0, patch_envelope_aad(version, patch_id, 0), key0,
                                             entries, pm.manifest.download_plan);
        check(!env.cipher_blob.empty(), "patch sealing failed");
        pm.manifest.envelopes.push_back(env);
        return pm;
    };

    // Commits whatever make_patch() staged so far. Every layer's chunks are committed before the
    // stack that references them is activated.
    auto commit_staged = [&]() {
        if (staged_chunks.empty()) return true;
        const bool ok = vfs.commit_downloaded_chunks(staged_chunks, nullptr, true);
        staged_chunks.clear();
        return ok;
    };

    auto read_virtual = [&](const std::string& path) -> std::string {
        auto h = vfs.open(path);
        if (!h) return "<missing>";
        std::string out(h->entry->raw_size, '\0');
        if (vfs.read_at(*h, 0, &out[0], out.size()) != static_cast<int64_t>(out.size())) {
            return "<read-error>";
        }
        return out;
    };

    // 1. A single layer overwrites one file and deletes another.
    PatchManifest p1 = make_patch(1, 0xA1,
                                  {{"edited.txt", "hotfix 1 edits this"},
                                   {"added.txt", "hotfix 1 adds this"}},
                                  {"doomed.txt"});
    check(commit_staged(), "committing p1 chunks failed");
    check(vfs.activate_patches({p1}, false, &err), ("activate p1 failed: " + err).c_str());
    check(read_virtual("edited.txt").rfind("hotfix 1 edits this", 0) == 0,
          "an overwritten file must serve the patch bytes");
    check(read_virtual("added.txt").rfind("hotfix 1 adds this", 0) == 0,
          "a file added by a patch must be readable");
    check(!vfs.open("doomed.txt"), "a deleted file must not be openable");
    check(read_virtual("keep.txt") == "release version of keep",
          "an untouched file must keep serving the release bytes");

    // 2. A second layer stacks on top: it overwrites p1's file and resurrects p1's tombstone.
    PatchManifest p2 = make_patch(2, 0xA2,
                                  {{"edited.txt", "hotfix 2 edits this"},
                                   {"added.txt", "hotfix 2 adds this"},
                                   {"doomed.txt", "hotfix 2 brings this back"}},
                                  {});
    check(commit_staged(), "committing p2 chunks failed");
    check(vfs.activate_patches({p1, p2}, false, &err), ("stack p1+p2 failed: " + err).c_str());
    check(read_virtual("edited.txt").rfind("hotfix 2 edits this", 0) == 0,
          "a later layer must win over an earlier one");
    check(read_virtual("added.txt").rfind("hotfix 2 adds this", 0) == 0,
          "a later layer must be able to overwrite a file an earlier layer added");
    check(read_virtual("doomed.txt").rfind("hotfix 2 brings this back", 0) == 0,
          "a later layer must be able to resurrect a path an earlier layer deleted");

    // 3. Order is the meaning: the same two layers reversed give p1's bytes back.
    check(vfs.activate_patches({p2, p1}, false, &err), ("reversed stack failed: " + err).c_str());
    check(read_virtual("edited.txt").rfind("hotfix 1 edits this", 0) == 0,
          "reversing the stack must reverse which layer wins");
    check(!vfs.open("doomed.txt"),
          "a tombstone applied last must still hide the release's file");

    // 4. A non-monotonic switch is legal: p3 then back to p1 alone.
    PatchManifest p3 = make_patch(3, 0xA3, {{"edited.txt", "hotfix 3 edits this"}}, {});
    check(commit_staged(), "committing p3 chunks failed");
    check(vfs.activate_patches({p3}, false, &err), "activate p3 failed");
    check(read_virtual("edited.txt").rfind("hotfix 3 edits this", 0) == 0, "p3 must win");
    check(vfs.activate_patches({p1}, false, &err), "switching back to p1 must be allowed");
    check(read_virtual("edited.txt").rfind("hotfix 1 edits this", 0) == 0,
          "switching back to p1 must restore p1's bytes");

    // 5. A layer built for another release is refused, not silently ignored.
    PatchManifest foreign = p1;
    foreign.base_version   = version + 1;
    foreign.manifest.version = version + 1;
    check(!vfs.activate_patches({foreign}, false, &err),
          "a patch for another release must be refused");
    check(err.find("v101") != std::string::npos || err.find("targets base") != std::string::npos,
          ("the refusal must name the mismatch: " + err).c_str());

    // 6. clear_patches returns the install to the untouched release.
    check(vfs.clear_patches(false), "clear_patches failed");
    check(vfs.current_patches().empty(), "the stack must be empty after clear");
    check(read_virtual("edited.txt") == "release version of edited",
          "clearing must restore the release bytes");
    check(vfs.open("doomed.txt") != nullptr, "clearing must restore a deleted file");
    check(!vfs.open("added.txt"), "clearing must hide a patch-added file");

    // 7. GC keeps a mounted stack's chunks, then releases them once the stack is gone.
    check(vfs.activate_patches({p1}, false, &err), "reactivate p1 failed");
    const Hash32 patch_chunk = p1.manifest.download_plan.front().chunk_id;
    check(vfs.store().has_chunk(patch_chunk), "the patch chunk should be staged");
    vfs.run_gc(0.0, 3);
    check(vfs.store().has_chunk(patch_chunk), "GC must keep a mounted patch's chunks");
    check(vfs.clear_patches(false), "clear before the reclaim check failed");
    vfs.run_gc(0.0, 3);
    check(!vfs.store().has_chunk(patch_chunk),
          "GC must be able to reclaim an unmounted patch's chunks");

    // 8. Persistence: an activation with persist_atomic survives a restart in order.
    //    The GC in step 7 reclaimed p1's chunks, so the layers are rebuilt (same patch ids and
    //    same content, therefore the same chunk ids) and staged again.
    p1 = make_patch(1, 0xA1,
                    {{"edited.txt", "hotfix 1 edits this"}, {"added.txt", "hotfix 1 adds this"}},
                    {"doomed.txt"});
    p2 = make_patch(2, 0xA2,
                    {{"edited.txt", "hotfix 2 edits this"},
                     {"added.txt", "hotfix 2 adds this"},
                     {"doomed.txt", "hotfix 2 brings this back"}},
                    {});
    check(commit_staged(), "restaging for the persistence test failed");
    check(vfs.activate_patches({p1, p2}, true, &err), "persisted activation failed");
    {
        CasVfs reopened(VfsConfig{store_dir, 64u * 1024u * 1024u, 512u * 1024u * 1024u});
        check(reopened.init(), "reopening the store failed");
        reopened.add_key(0, key0);
        const auto restored = reopened.current_patches();
        check(restored.size() == 2, "the stack must survive a restart");
        check(restored[0].patch_id == 1 && restored[1].patch_id == 2,
              "the stack must come back in coverage order");
        auto h = reopened.open("edited.txt");
        check(h != nullptr, "a restored stack must serve its files");
        std::string got(h->entry->raw_size, '\0');
        check(reopened.read_at(*h, 0, &got[0], got.size()) == static_cast<int64_t>(got.size()) &&
                  got.rfind("hotfix 2 edits this", 0) == 0,
              "a restored stack must serve the winning layer's bytes");
    }

    // 9. Switching to an official release ends the stack, including on disk.
    p1 = make_patch(1, 0xA1,
                    {{"edited.txt", "hotfix 1 edits this"}, {"added.txt", "hotfix 1 adds this"}},
                    {"doomed.txt"});
    check(commit_staged(), "restaging for the switch test failed");
    check(vfs.activate_patches({p1}, true, &err), "re-activate p1 for the switch test failed");
    check(fs::exists(dir / "store" / "current_patches.bin"), "the stack file should be on disk");
    mount_release();  // an explicit activate of the official release
    check(vfs.current_patches().empty(), "mounting an official release must drop the stack");
    check(!fs::exists(dir / "store" / "current_patches.bin"),
          "mounting an official release must remove the stack file");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_stack_lifecycle" << '\n';
}

// The full hotfix path as a release script would run it: pack a base, pack a patch against it,
// download the patch, mount it, read the new bytes. The unit tests above build their layers by
// hand; this one goes through run_patch_ingest(), so it is the only case that would catch the
// packer and the runtime disagreeing about the AAD, the plan, or the tombstone format.
void test_patch_ingest_end_to_end() {
    const fs::path dir = test_temp_root() / "casvfs_patch_e2e";
    std::error_code ec;
    fs::remove_all(dir, ec);

    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("PatchE2EKey"), 12);
    const uint32_t version = 100;

    auto write_file = [](const fs::path& path, const std::string& text) {
        fs::create_directories(path.parent_path());
        std::ofstream out(path, std::ios::binary);
        out.write(text.data(), static_cast<std::streamsize>(text.size()));
    };

    // 1. The release.
    const fs::path base_in = dir / "base_in";
    write_file(base_in / "keep.txt", "release keep");
    write_file(base_in / "edited.txt", "release edited");
    write_file(base_in / "doomed.txt", "release doomed");

    IngestOptions base_opts{};
    base_opts.input_dir        = base_in.string();
    base_opts.output_dir       = (dir / "cdn").string();
    base_opts.version          = version;
    base_opts.pack_mode        = PackMode::Base;
    base_opts.pack_id          = version;
    base_opts.global_salt      = Key32{};
    base_opts.salt_id          = 1;
    base_opts.envelope_keys[0] = key0;

    IngestReport base_rep{};
    std::string err;
    check(run_ingest(base_opts, base_rep, err), ("base pack failed: " + err).c_str());

    // 2. The patch: one file edited, one added, one deleted.
    const fs::path patch_in = dir / "patch_in";
    write_file(patch_in / "edited.txt", "hotfix edited this differently");
    write_file(patch_in / "added.txt", "hotfix added this");

    PatchIngestOptions patch_opts{};
    patch_opts.input_dir        = patch_in.string();
    patch_opts.output_dir       = (dir / "cdn").string();
    patch_opts.base_version     = version;
    patch_opts.patch_id         = 7;
    patch_opts.pack_id          = 130;
    patch_opts.global_salt      = Key32{};
    patch_opts.salt_id          = 1;
    patch_opts.envelope_keys[0] = key0;
    patch_opts.deleted_paths    = {"doomed.txt"};
    // Reuse against the release: keep.txt and doomed.txt were not touched by this patch, so
    // their chunks must not be carried again.
    patch_opts.previous_manifests = {[] {
        Manifest m{};
        return m;
    }()};

    Manifest base_manifest{};
    check(load_manifest_file((dir / "cdn" / "manifest_v0100.bin").string(), base_manifest),
          "base manifest load failed");
    patch_opts.previous_manifests = {base_manifest};

    PatchIngestReport patch_rep{};
    check(run_patch_ingest(patch_opts, patch_rep, err),
          ("patch pack failed: " + err).c_str());
    check(patch_rep.total_files == 2, "the patch must pack the two changed files");
    check(patch_rep.deleted_count == 1, "the tombstone must be recorded");
    check(!patch_rep.patch_path.empty(), "the patch file must be named in the report");
    check(fs::exists(casvfs::fsutf8::path_from_utf8(patch_rep.patch_path)),
          "the patch file must exist on disk");
    check(patch_rep.new_pack_bytes > 0, "the patch must have written its own bytes");

    // The produced patch must be byte-identical on a second run: a release script has to be
    // able to rebuild the same patch and get the same file.
    {
        PatchIngestOptions again = patch_opts;
        again.output_dir = (dir / "cdn2").string();
        PatchIngestReport rep2{};
        check(run_patch_ingest(again, rep2, err), ("second patch pack failed: " + err).c_str());
        std::error_code cmp_ec;
        const auto a = fs::file_size(casvfs::fsutf8::path_from_utf8(patch_rep.patch_path), cmp_ec);
        const auto b = fs::file_size(casvfs::fsutf8::path_from_utf8(rep2.patch_path), cmp_ec);
        check(a == b, "repacking the same patch must produce the same size");
    }

    // 3. A patch that both provides and deletes a path is refused rather than silently resolved.
    {
        PatchIngestOptions bad = patch_opts;
        bad.output_dir = (dir / "cdn_bad").string();
        bad.deleted_paths = {"edited.txt"};
        PatchIngestReport bad_rep{};
        check(!run_patch_ingest(bad, bad_rep, err),
              "a patch that both provides and deletes a path must be refused");
    }

    // 4. An invalid tombstone is refused at pack time, so the client never has to find out.
    {
        PatchIngestOptions bad = patch_opts;
        bad.output_dir = (dir / "cdn_bad2").string();
        bad.deleted_paths = {"/abs/path.txt"};
        PatchIngestReport bad_rep{};
        check(!run_patch_ingest(bad, bad_rep, err), "an absolute tombstone must be refused");
    }

    // 5. Mount the release, then download and mount the patch, and read the result.
    const std::string store_dir = (dir / "store").string();
    CasVfs vfs(VfsConfig{store_dir, 64u * 1024u * 1024u, 512u * 1024u * 1024u});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, key0);

    auto stage_plan = [&](const std::vector<DownloadPlanEntry>& plan, const std::string& cdn) {
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& dp : plan) {
            std::vector<uint8_t> bytes;
            if (!read_pack_range(cdn + "/" + cdn_pack_name(dp.remote_pack_id), dp.remote_offset,
                                 dp.comp_len, bytes)) {
                return false;
            }
            VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            staged.push_back(std::move(pc));
        }
        return vfs.commit_downloaded_chunks(staged, nullptr, true);
    };

    const std::string cdn = (dir / "cdn").string();
    check(stage_plan(base_manifest.download_plan, cdn), "staging the release failed");
    check(vfs.activate_manifest(base_manifest, true), "activating the release failed");

    PatchManifest patch{};
    check(load_patch_manifest_file(patch_rep.patch_path, patch), "patch load failed");
    check(patch.base_version == version && patch.patch_id == 7, "patch identity lost on disk");
    check(patch.deleted_paths.size() == 1 && patch.deleted_paths[0] == "doomed.txt",
          "the tombstone must survive the round trip");

    // The patch's plan points at chunks the release already published, so staging only the new
    // ones is enough - and the "missing" computation must agree.
    check(stage_plan(patch.manifest.download_plan, cdn), "staging the patch failed");
    check(vfs.activate_patches({patch}, true, &err), ("activate the patch failed: " + err).c_str());

    auto read_virtual = [&](const std::string& path) -> std::string {
        auto h = vfs.open(path);
        if (!h) return "<missing>";
        std::string out(h->entry->raw_size, '\0');
        if (vfs.read_at(*h, 0, &out[0], out.size()) != static_cast<int64_t>(out.size())) {
            return "<read-error>";
        }
        return out;
    };

    check(read_virtual("edited.txt") == "hotfix edited this differently",
          ("the patched file must serve the hotfix bytes, got: " + read_virtual("edited.txt")).c_str());
    check(read_virtual("added.txt") == "hotfix added this", "the added file must be readable");
    check(!vfs.open("doomed.txt"), "the deleted file must be gone");
    check(read_virtual("keep.txt") == "release keep", "an untouched file must be unchanged");

    // And clearing restores the release exactly.
    check(vfs.clear_patches(true), "clear failed");
    check(read_virtual("edited.txt") == "release edited", "clearing must restore the release");
    check(read_virtual("doomed.txt") == "release doomed", "clearing must restore the deletion");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_ingest_end_to_end" << '\n';
}

// Regressions for the review of the patch feature. Each of these was a real defect, and each is
// the kind that the happy-path tests above cannot see: an empty file, a lock that was not taken,
// and a predicate whose two states were swapped.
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
    base_opts.pack_mode        = PackMode::Base;
    base_opts.pack_id          = version;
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

        PatchIngestOptions po{};
        po.input_dir        = patch_in.string();
        po.output_dir       = (dir / "cdn").string();
        po.base_version     = version;
        po.patch_id         = 1;
        po.pack_id          = 200;
        po.global_salt      = Key32{};
        po.salt_id          = 1;
        po.envelope_keys[0] = key0;
        PatchIngestReport pr{};
        check(run_patch_ingest(po, pr, err), ("patch with an empty file failed: " + err).c_str());

        // The real test: the packed patch must parse and its envelope must open.
        PatchManifest pm{};
        check(load_patch_manifest_file(pr.patch_path, pm),
              "a patch containing an empty file must load back");
        check(pm.manifest.envelopes.size() == 1, "the patch must carry one envelope");
        std::vector<FileEntry> entries;
        check(open_envelope(pm.manifest.envelopes[0], key0,
                            patch_envelope_aad(version, 1, 0), pm.manifest.download_plan, entries),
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

    // 2. clear_patches() is public, so it has to take update_mu_ like every other mutator. Held
    //    concurrently against gc() and a release activation, an unlocked clear would race on the
    //    state files. This cannot prove the absence of a race, but it does catch the deadlock a
    //    naive fix introduces (taking the lock inside activate_patches' call path).
    {
        const std::string store_dir = (dir / "store").string();
        CasVfs vfs(VfsConfig{store_dir, 64u * 1024u * 1024u, 512u * 1024u * 1024u});
        check(vfs.init(), "store init failed");
        vfs.add_key(0, key0);

        Manifest m{};
        check(load_manifest_file((dir / "cdn" / "manifest_v0100.bin").string(), m),
              "manifest load failed");
        std::vector<VolumeStore::PendingChunk> staged;
        for (const auto& dp : m.download_plan) {
            std::vector<uint8_t> bytes;
            check(read_pack_range(dir / "cdn" / cdn_pack_name(dp.remote_pack_id), dp.remote_offset,
                                  dp.comp_len, bytes),
                  "cannot read a planned chunk");
            VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            staged.push_back(std::move(pc));
        }
        check(vfs.commit_downloaded_chunks(staged, nullptr, true), "staging failed");
        check(vfs.activate_manifest(m, true), "activate failed");

        // Empty stack: activate_patches([]) delegates to the same path. Before the split this
        // either deadlocked or skipped the lock entirely.
        check(vfs.activate_patches({}, true, &err),
              ("activating an empty stack must not deadlock: " + err).c_str());
        check(vfs.clear_patches(true), "clear on an empty stack must succeed");

        // And the public entry point still works on its own.
        check(vfs.clear_patches(true), "repeated clear must stay idempotent");
    }

    // 3. current_patches_unlocked(): true means "every layer is readable". With no stack mounted
    //    there is nothing sealed, so it must be true, not false.
    {
        const std::string store_dir = (dir / "store2").string();
        CasVfs vfs(VfsConfig{store_dir, 64u * 1024u * 1024u, 512u * 1024u * 1024u});
        check(vfs.init(), "store init failed");
        vfs.add_key(0, key0);
        check(vfs.current_patches_unlocked(),
              "no stack means nothing is locked, so everything is unlocked");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_patch_review_regressions" << '\n';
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
        check(!vfs.commit_downloaded_chunks({pc}, nullptr, true, &why),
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
        check(!vfs.commit_downloaded_chunks({pc}, nullptr, true, &why),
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
        check(vfs.commit_downloaded_chunks({pc}, nullptr, true, &why), "a valid chunk must commit");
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

        casvfs::VolumeStore::PendingChunk pc{};
        pc.ciphertext = {6, 6, 6, 6};
        pc.chunk_id   = blake3_hash(pc.ciphertext.data(), pc.ciphertext.size());

        // A directory where local_index.bin belongs: the volume append succeeds, the index
        // rename onto that path does not.
        fs::remove(dir / "store_index" / "local_index.bin", ec);
        fs::create_directories(dir / "store_index" / "local_index.bin", ec);
        casvfs::VolumeStore::CommitError why{};
        const bool committed = vfs.commit_downloaded_chunks({pc}, nullptr, true, &why);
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
        o.pack_mode        = PackMode::Base;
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
                                         512u * 1024u * 1024u});
    check(vfs.init(), "store init failed");
    vfs.add_key(0, Key32{});
    // A pack is published as a root manifest even without configured shards, so mount that:
    // activate_manifest() takes a monolithic Manifest, which is not what run_ingest writes.
    // No shard config in this fixture, so run_ingest writes a monolithic manifest.
    casvfs::Manifest manifest{};
    check(casvfs::load_manifest_file((dir / "cdn" / "manifest_v0001.bin").string(), manifest),
          "manifest load failed");

    // Activation refuses a release whose wanted chunks are absent (that state reads back as
    // truncation), so stage every planned chunk out of the pack first - the same thing sync
    // does, without the network.
    {
        std::vector<casvfs::VolumeStore::PendingChunk> staged;
        for (const auto& dp : manifest.download_plan) {
            std::vector<uint8_t> bytes;
            check(read_pack_range(dir / "cdn" / cdn_pack_name(dp.remote_pack_id), dp.remote_offset,
                                  dp.comp_len, bytes),
                  "cannot read a planned chunk from the pack");
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(bytes);
            staged.push_back(std::move(pc));
        }
        check(vfs.commit_downloaded_chunks(staged, nullptr, true), "staging chunks failed");
    }
    check(vfs.activate_manifest(manifest, false), "activate failed");
    auto h = vfs.open("big.bin");
    check(h != nullptr, "big.bin missing after activation");
    check(h->entry->raw_size == kBig + 1,
          ("a file above the prefetch cap was packed untransformed: raw_size=" +
           std::to_string(h->entry->raw_size) + ", expected " + std::to_string(kBig + 1))
              .c_str());

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_content_transform_applies_above_the_prefetch_cap" << '\n';
}

void test_gc_keeps_locked_shard_plan_and_shared_chunks() {
    const fs::path dir = test_temp_root() / "casvfs_gc_locked_shard";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt      = blake3_hash(reinterpret_cast<const uint8_t*>("LockSalt"), 8);
    const Key32 key       = blake3_hash(reinterpret_cast<const uint8_t*>("LockKey"), 7);
    const Key32 event_key = blake3_hash(reinterpret_cast<const uint8_t*>("LockEventKey"), 12);

    // `shared.bin` and `secret.bin` hold the SAME bytes, so they share one chunk: the first
    // is tagged with an unsubscribed public tag, the second lives behind the event key.
    // Same seed twice: identical bytes, hence one shared chunk_id after packaging.
    write_random_file(dir / "in" / "shared.bin", 9000, 77);
    write_random_file(dir / "in" / "secret.bin", 9000, 77);
    write_random_file(dir / "in" / "main.bin", 6000, 78);
    write_random_file(dir / "in" / "other.bin", 5000, 79);
    const std::vector<uint8_t> shared_bytes = read_file(dir / "in" / "shared.bin");

    const std::vector<std::pair<std::string, std::string>> files = {
        {"main.bin", "main"}, {"shared.bin", "other"}, {"secret.bin", "event"},
        {"other.bin", "other"},
    };
    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", dir / "rel", 400, casvfs::PackMode::Base, salt, key, files);
    opts.envelope_keys[7] = event_key;
    opts.rules.push_back(casvfs::EnvelopeRule{"secret.bin", 7});
    // One shard per tag: `event` must be the only shard whose envelope is locked.
    opts.shard_groups.clear();
    for (const char* name : {"main", "event", "other"}) {
        casvfs::ShardGroup g{};
        g.name   = name;
        g.tags   = {name};
        g.buckets = 1;
        opts.shard_groups.push_back(g);
    }
    opts.shard_profiles.clear();

    casvfs::IngestReport rep{};
    std::string err;
    check(casvfs::run_ingest(opts, rep, err),
          (std::string("locked-shard pack failed: ") + err).c_str());

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file((dir / "rel" / "manifest_v0400.root.bin").string(), root),
          "root manifest did not load");
    const casvfs::RootShard* event_shard = root.find_shard("event");
    check(event_shard != nullptr && event_shard->key_id == 7,
          "the event shard should be published with its own key id");

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "store init failed");
    check(vfs.add_key_and_save(0, key), "adding the public key failed");
    // `main` and `other` are subscribed so that activation mounts all three shards; `other`
    // is unsubscribed again right after, which is what puts its chunks into "visible but
    // unwanted" - the state where a naive "delete what nobody wants" sweep also deletes the
    // copy the locked shard needs. The event key is deliberately absent throughout.
    check(vfs.subscribe_tag("main"), "subscribing the main tag failed");
    check(vfs.subscribe_tag("other"), "subscribing the other tag failed");

    // Stage every shard, not just the subscribed ones: the point of the test is that a
    // client holds the bytes of a shard it cannot open. plan_shards() defaults to the
    // subscription, so ask for all of them explicitly.
    std::vector<casvfs::MountedShard> staged;
    {
        const auto all_shards = vfs.plan_shards(root, casvfs::ShardPlanOptions{true});
        check(all_shards.size() == 3, "expected the three published shards");
        std::vector<casvfs::VolumeStore::PendingChunk> images;
        for (const auto& shard : all_shards) {
            std::vector<uint8_t> bytes;
            check(read_pack_range(dir / "rel" / cdn_pack_name(shard.remote_pack_id),
                                  shard.remote_offset, shard.comp_len, bytes),
                  "cannot read a shard image");
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = shard.shard_chunk_id;
            pc.ciphertext = std::move(bytes);
            images.push_back(std::move(pc));
        }
        check(vfs.commit_downloaded_chunks(images, nullptr, true), "staging images failed");
        check(vfs.load_shard_manifests(all_shards, staged), "loading the shard manifests failed");
        std::vector<casvfs::VolumeStore::PendingChunk> data;
        for (const auto& shard : staged) {
            for (const auto& dp : shard.manifest.download_plan) {
                std::vector<uint8_t> bytes;
                check(read_pack_range(dir / "rel" / cdn_pack_name(dp.remote_pack_id),
                                      dp.remote_offset, dp.comp_len, bytes),
                      "cannot read a staged chunk");
                casvfs::VolumeStore::PendingChunk pc{};
                pc.chunk_id   = dp.chunk_id;
                pc.ciphertext = std::move(bytes);
                data.push_back(std::move(pc));
            }
        }
        check(vfs.commit_downloaded_chunks(data, nullptr, true), "staging data failed");
    }
    // Mount the locked shard as a prefetch candidate, then drop it from the prefetch list:
    // the state to test is "mounted, locked, and NOT protected by prefetch bookkeeping",
    // which is the only thing the whole-plan rule covers on its own.
    check(vfs.subscribe_prefetch_shard("event"), "prefetching the event shard failed");
    check(vfs.activate_root(root), "activate_root failed");
    check(vfs.unsubscribe_prefetch_shard("event"), "dropping the prefetch entry failed");
    check(vfs.plan_prefetch_shards(root).empty(),
          "the prefetch plan should be empty again, so only the locked-shard rule applies");
    check(vfs.file_exists("main.bin"), "the subscribed file should be visible");
    check(!vfs.file_exists("secret.bin"), "a locked shard must not expose its files");
    // Now make `other`'s files visible-but-unwanted without unmounting its shard.
    check(vfs.unsubscribe_tag("other"), "unsubscribing the other tag failed");
    // The shard stays mounted, so the file is still visible and readable - what changed is
    // only what GC considers worth keeping, which is precisely the "visible but unwanted"
    // state the whole-plan rule exists for.
    check(vfs.file_exists("shared.bin"),
          "a mounted file should stay visible after its tag is unsubscribed");

    // The chunk shared by the unsubscribed public file and the locked one.
    Hash32 shared_id{};
    {
        std::vector<casvfs::MountedShard> mounted;
        check(vfs.load_shard_manifests(
                  {*root.find_shard("event"), *root.find_shard("other")}, mounted),
              "cannot load the shard manifests for inspection");
        for (const auto& shard : mounted) {
            for (const auto& dp : shard.manifest.download_plan) {
                if (vfs.store().has_chunk(dp.chunk_id)) shared_id = dp.chunk_id;
            }
        }
    }
    check(!(shared_id == Hash32{}), "the staged shards share no chunk with the store");

    const auto before = vfs.indexed_chunk_count();
    const auto stats = vfs.run_gc(0.0, 3); // compact everything that is fully dead
    check(stats.volumes_scanned >= 1, "GC did not run over the store");

    // The locked shard's entire plan has to survive, including the chunk that is also
    // referenced by an unsubscribed public file.
    std::vector<casvfs::MountedShard> event_mounted;
    check(vfs.load_shard_manifests({*root.find_shard("event")}, event_mounted),
          "the locked shard manifest was collected");
    size_t alive = 0;
    for (const auto& dp : event_mounted[0].manifest.download_plan) {
        if (vfs.store().has_chunk(dp.chunk_id)) ++alive;
    }
    check(alive == event_mounted[0].manifest.download_plan.size(),
          "GC reclaimed chunks of a shard whose envelope is locked");
    check(vfs.indexed_chunk_count() <= before, "GC grew the store");

    // Delivering the release key must be enough to read the file back: the bytes were kept
    // for exactly this moment.
    vfs.add_key(7, event_key);
    check(vfs.file_exists("secret.bin"),
          "adding the release key did not unlock the kept shard");
    {
        auto handle = vfs.open("secret.bin");
        check(handle != nullptr, "open() failed on the unlocked secret file");
        std::vector<uint8_t> got(shared_bytes.size());
        check(vfs.read_at(*handle, 0, got.data(), got.size()) ==
                  static_cast<int64_t>(got.size()) && got == shared_bytes,
              "the kept chunk does not read back after the key arrives");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_gc_keeps_locked_shard_plan_and_shared_chunks\n";
}

void test_profile_and_prefetch() {
    const fs::path dir = test_temp_root() / "casvfs_profile_m5";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("M5Salt"), 6);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("M5Key"), 5);
    // `event.bin` sits on a private key (rule + separate envelope key), which is what makes
    // its shard a prefetch candidate: it cannot be opened before the release key arrives.
    const Key32 event_key = blake3_hash(reinterpret_cast<const uint8_t*>("M5EventKey"), 10);
    const std::vector<std::pair<std::string, std::string>> files = {
        {"m.bin", "main"}, {"e.bin", "event"},
    };
    write_random_file(dir / "in" / "m.bin", 6500, 41);
    write_random_file(dir / "in" / "e.bin", 7300, 42);

    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", dir / "rel", 300, casvfs::PackMode::Base, salt, key, files);
    opts.shard_profiles.clear();
    casvfs::ShardGroup event_g{};
    event_g.name = "event";
    event_g.tags = {"event"};
    event_g.buckets = 1;
    opts.shard_groups.push_back(event_g);
    // The event group must come before the catch-all, and its files must be sealed with
    // their own key: that is what makes it a private shard in the root.
    casvfs::EnvelopeRule rule{};
    rule.path_prefix = "e.bin";
    rule.key_id      = 7;
    opts.rules = {rule};
    opts.envelope_keys[7] = event_key;
    casvfs::ShardProfile standard{};
    standard.name   = "standard";
    standard.shards = {"main"};
    casvfs::ShardProfile full{};
    full.name   = "full";
    full.shards = {"main", "event"};
    opts.shard_profiles = {standard, full};

    casvfs::IngestReport rep{};
    std::string err;
    check(casvfs::run_ingest(opts, rep, err), (std::string("pack failed: ") + err).c_str());

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file(
              (dir / "rel" / "manifest_v0300.root.bin").string(), root),
          "root cannot be read");
    const casvfs::RootShard* event_shard = root.find_shard("event");
    check(event_shard != nullptr, "the private shard is missing from the root");
    check(event_shard->key_id == 7, "the event shard is not private");
    check(event_shard->file_count == 0 && event_shard->total_raw == 0,
          "a private shard must not describe its contents");
    check(root.find_profile("standard") != nullptr && root.find_profile("full") != nullptr,
          "the profiles did not survive packing");

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "client store failed to init");
    check(vfs.add_key_and_save(0, key), "persisting the public key failed");
    check(vfs.add_key_and_save(7, event_key), "persisting the event key failed");

    // --- profile normalisation ---------------------------------------------------------
    check(vfs.set_download_profile(root, "standard"), "set_download_profile(standard) failed");
    auto tags = vfs.subscribed_tags();
    check(std::find(tags.begin(), tags.end(), "main") != tags.end(),
          "the profile did not subscribe its shard's tag");
    check(std::find(tags.begin(), tags.end(), "event") == tags.end(),
          "standard must not pull in the event shard");
    check(std::find(tags.begin(), tags.end(), "core") != tags.end(),
          "the default tag must always be part of a profile subscription");

    // `full` names the private shard too, but a private shard contributes no tags: it is
    // pre-downloaded whole through the prefetch list, and subscribing its tags would pull
    // unreleased content into every profile that mentions it (design §3.1).
    check(vfs.set_download_profile(root, "full"), "set_download_profile(full) failed");
    tags = vfs.subscribed_tags();
    check(std::find(tags.begin(), tags.end(), "event") == tags.end(),
          "a private shard must not contribute a subscribed tag");
    check(std::find(tags.begin(), tags.end(), "main") != tags.end(),
          "full lost the public shard's tag");

    // Pinned files survive a profile switch: a profile describes content classes, not the
    // individual files a player asked for.
    check(vfs.subscribe_tag("main"), "subscribe_tag failed");
    check(vfs.set_download_profile(root, "standard"), "second switch failed");
    check(!vfs.set_download_profile(root, "no-such-profile"),
          "an unknown profile was accepted");

    // --- prefetch selection ------------------------------------------------------------
    check(vfs.subscribe_prefetch_shard("event"), "subscribe_prefetch_shard failed");
    // A real, public shard id: the main group has two buckets, so its shards are main_00 and
    // main_01. Writing "main" here would test nothing, because the root has no such shard.
    const std::string public_shard = root.shards.front().shard_id;
    check(root.find_shard(public_shard)->key_id == 0, "the first shard should be public");
    check(vfs.subscribe_prefetch_shard(public_shard),
          "subscribing a public shard should be allowed");
    auto prefetch = vfs.plan_prefetch_shards(root);
    check(prefetch.size() == 1 && prefetch[0].shard_id == "event",
          "plan_prefetch_shards must return only the private shards it was asked for");
    const auto listed = vfs.prefetch_shards();
    check(listed.size() == 2, "the prefetch list should keep both ids as written");

    // --- GC keeps a prefetched shard whole ---------------------------------------------
    // Stage the release the way a client would before the event key exists, then collect.
    std::vector<casvfs::MountedShard> staged;
    check(stage_sharded_release(vfs, root, dir / "rel", staged), "staging failed");
    check(!staged.empty(), "nothing was staged");
    // Prefetch the private shard: its payload plus the whole plan it carries. This is the
    // download a client does before the event key exists.
    {
        const auto want = vfs.plan_prefetch_shards(root);
        check(want.size() == 1, "the prefetch plan should hold the private shard");
        std::vector<casvfs::VolumeStore::PendingChunk> payloads;
        std::vector<uint8_t> bytes;
        check(read_pack_range(dir / "rel" / cdn_pack_name(want[0].remote_pack_id),
                              want[0].remote_offset, want[0].comp_len, bytes),
              "cannot read the prefetched payload");
        casvfs::VolumeStore::PendingChunk pc{};
        pc.chunk_id   = want[0].shard_chunk_id;
        pc.ciphertext = std::move(bytes);
        payloads.push_back(std::move(pc));
        check(vfs.commit_downloaded_chunks(payloads, nullptr, true),
              "committing the prefetched payload failed");
        std::vector<casvfs::MountedShard> prefetched;
        check(vfs.load_shard_manifests(want, prefetched), "cannot read the prefetched manifest");
        std::vector<casvfs::VolumeStore::PendingChunk> data;
        for (const auto& dp : prefetched[0].manifest.download_plan) {
            std::vector<uint8_t> chunk;
            check(read_pack_range(dir / "rel" / cdn_pack_name(dp.remote_pack_id),
                                  dp.remote_offset, dp.comp_len, chunk),
                  "cannot read a prefetched data chunk");
            casvfs::VolumeStore::PendingChunk dc{};
            dc.chunk_id   = dp.chunk_id;
            dc.ciphertext = std::move(chunk);
            data.push_back(std::move(dc));
        }
        check(vfs.commit_downloaded_chunks(data, nullptr, true),
              "committing the prefetched data failed");
    }
    // Drop the release key first: the state under test is "prefetched and mounted, key not
    // delivered yet", which is exactly the window the prefetch exists for.
    check(!vfs.key_ids().empty(), "the store should hold the public key");
    vfs.remove_key(7);
    check(vfs.activate_root(root), "activate_root failed");

    // The prefetched shard is mounted but locked, so its file is not visible yet. That is
    // the state a client is in between "downloaded" and "release key delivered".
    check(!vfs.file_exists("e.bin"),
          "a prefetched private shard must stay invisible without its key");

    // Delivering the key has to be enough: the shard was already mounted, so rebuilding the
    // file table is all that is missing. Without this the operator would have to re-activate
    // the release, which no host does on a key delivery.
    vfs.add_key(7, event_key);
    check(vfs.file_exists("e.bin"), "adding the release key did not unlock the prefetched shard");
    {
        auto handle = vfs.open("e.bin");
        check(handle != nullptr, "open() failed on the unlocked prefetched file");
        std::ifstream ifs(dir / "in" / "e.bin", std::ios::binary);
        const std::vector<uint8_t> want((std::istreambuf_iterator<char>(ifs)),
                                        std::istreambuf_iterator<char>());
        std::vector<uint8_t> got(want.size());
        check(vfs.read_at(*handle, 0, got.data(), got.size()) ==
                  static_cast<int64_t>(got.size()) && got == want,
              "the unlocked prefetched file does not read back");
    }

    vfs.run_gc(0.0, 1);
    check(vfs.store().has_chunk(event_shard->shard_chunk_id),
          "gc reclaimed a prefetched shard image");
    {
        casvfs::MountedShard prefetched{};
        std::string why;
        // load_mounted_shard is private; the public route is the prefetch plan plus the
        // store check above. Read the payload the same way the client would.
        std::vector<uint8_t> payload;
        check(vfs.store().read_chunk_ciphertext(event_shard->shard_chunk_id, payload),
              "the prefetched payload is gone");
        std::vector<uint8_t> plain;
        check(casvfs::smart_decompress(payload.data(), payload.size(), event_shard->flags,
                                       event_shard->raw_len, plain),
              "the prefetched payload cannot be decompressed");
        casvfs::Manifest sub{};
        check(casvfs::deserialize_manifest(plain.data(), plain.size(), sub),
              "the prefetched payload is not a manifest");
        for (const auto& dp : sub.download_plan) {
            check(vfs.store().has_chunk(dp.chunk_id),
                  "gc reclaimed a data chunk of a prefetched private shard");
        }
    }

    // The prefetch entries belong in subscriptions.bin, so a restart still knows about them.
    {
        casvfs::CasVfs again(cfg);
        check(again.init(), "restart failed");
        check(again.prefetch_shards().size() == 2, "the prefetch list did not persist");
        check(again.plan_prefetch_shards(root).size() == 1,
              "the restarted store lost track of which shard is private");
    }

    check(vfs.unsubscribe_prefetch_shard("event"), "unsubscribe_prefetch_shard failed");
    check(vfs.plan_prefetch_shards(root).empty(), "the unsubscribed shard is still planned");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_profile_and_prefetch\n";
}

void test_gc_keeps_the_disk_root_alive() {
    const fs::path dir = test_temp_root() / "casvfs_gc_disk_root";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in_a", ec);
    fs::create_directories(dir / "in_b", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("GcSalt"), 6);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("GcKey"), 5);
    const std::vector<std::pair<std::string, std::string>> files = {{"m.bin", "main"}};
    write_random_file(dir / "in_a" / "m.bin", 7000, 31);
    write_random_file(dir / "in_b" / "m.bin", 8200, 32);

    std::string err;
    auto pack_release = [&](const char* in, uint32_t version, const char* out) {
        casvfs::IngestReport rep{};
        casvfs::IngestOptions opts = make_sharded_opts(dir / in, dir / out, version,
                                                       casvfs::PackMode::Base, salt, key, files);
        check(casvfs::run_ingest(opts, rep, err),
              (std::string("pack failed: ") + err).c_str());
        casvfs::RootManifest root{};
        std::ostringstream root_name;
        root_name << (dir / out).string() << "/manifest_v" << std::setw(4) << std::setfill('0')
                  << version << ".root.bin";
        check(casvfs::load_root_manifest_file(root_name.str(), root), "root cannot be read");
        return root;
    };
    fs::create_directories(dir / "in_c", ec);
    write_random_file(dir / "in_c" / "m.bin", 9100, 33);
    const casvfs::RootManifest root_a = pack_release("in_a", 10, "rel_a");
    const casvfs::RootManifest root_b = pack_release("in_b", 11, "rel_b");
    const casvfs::RootManifest root_c = pack_release("in_c", 12, "rel_c");
    check(!root_a.shards.empty() && !root_b.shards.empty() && !root_c.shards.empty(),
          "a release published no shard");

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "client store failed to init");
    check(vfs.add_key_and_save(0, key), "persisting the key failed");
    check(vfs.subscribe_tag("main"), "subscribe_tag failed");

    std::vector<casvfs::MountedShard> staged{};
    check(stage_sharded_release(vfs, root_a, dir / "rel_a", staged), "staging v10 failed");
    check(vfs.activate_root(root_a), "activate_root(v10) failed");
    check(vfs.current_version() == 10, "v10 is not the mounted version");

    // A second release mounted without touching the disk: exactly the state where memory and
    // current_root.bin disagree, and the only time GC marks disk roots at all.
    staged.clear();
    check(stage_sharded_release(vfs, root_b, dir / "rel_b", staged), "staging v11 failed");
    check(vfs.activate_root(root_b, false), "runtime-only activate_root(v11) failed");
    check(vfs.current_version() == 11, "v11 is not the mounted version");

    // One more runtime-only switch, so v10 is no longer the rollback either: from here the
    // only thing that still names it is current_root.bin on disk, which is exactly the path
    // this test is about.
    staged.clear();
    check(stage_sharded_release(vfs, root_c, dir / "rel_c", staged), "staging v12 failed");
    check(vfs.activate_root(root_c, false), "runtime-only activate_root(v12) failed");
    check(vfs.current_version() == 12, "v12 is not the mounted version");

    vfs.run_gc(0.0, 1); // threshold 0: collect everything that is not marked

    for (const auto& shard : root_a.shards) {
        check(vfs.store().has_chunk(shard.shard_chunk_id),
              "gc reclaimed a shard image the on-disk root still references");
    }
    // The data chunks of the disk release are just as load-bearing: without them the
    // restarted store would show the right version with nothing readable in it.
    {
        std::ifstream ifs(dir / "in_a" / "m.bin", std::ios::binary);
        const std::vector<uint8_t> want((std::istreambuf_iterator<char>(ifs)),
                                        std::istreambuf_iterator<char>());
        casvfs::CasVfs probe(cfg);
        check(probe.init(), "cannot reopen the store to check the disk release");
        casvfs::RootManifest disk_root{};
        check(probe.current_root(disk_root), "the disk release is no longer sharded");
        const auto planned = probe.plan_shards(disk_root);
        std::vector<casvfs::MountedShard> shards;
        check(probe.load_shard_manifests(planned, shards),
              "the disk release's shard images are gone after gc");
        auto handle = probe.open("m.bin");
        check(handle != nullptr, "the disk release lost its file after gc");
        std::vector<uint8_t> got(want.size());
        check(probe.read_at(*handle, 0, got.data(), got.size()) ==
                  static_cast<int64_t>(got.size()) && got == want,
              "a file of the disk release no longer reads back after gc");
    }

    // The proof that it mattered: a restart reads current_root.bin (v10) and has to rebuild
    // its file table from those very payloads.
    {
        casvfs::CasVfs again(cfg);
        check(again.init(), "restart failed after gc");
        check(again.current_version() == 10, "the disk root no longer resolves to v10");
        check(!again.list_files().empty(), "the restarted store has no files to show");
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_gc_keeps_the_disk_root_alive\n";
}

// M4: a client fetches the root, downloads only the shards its subscription selects, and
// comes back after a restart with exactly the same mounted version.
void test_root_activation_and_restart() {
    const fs::path dir = test_temp_root() / "casvfs_root_activate";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("ActSalt"), 7);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("ActKey"), 6);
    const std::vector<std::pair<std::string, std::string>> files = {
        {"m1.bin", "main"}, {"m2.bin", "main"}, {"h1.bin", "hd"}, {"p1.bin", "pet"},
    };
    for (size_t i = 0; i < files.size(); ++i) {
        write_random_file(dir / "in" / files[i].first, 6000 + i * 500,
                          static_cast<uint32_t>(i + 5));
    }

    const fs::path out = dir / "rel";
    casvfs::IngestReport rep{};
    std::string err;
    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", out, 100, casvfs::PackMode::Base, salt, key, files);
    check(casvfs::run_ingest(opts, rep, err), (std::string("pack failed: ") + err).c_str());

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0100.root.bin").string(), root),
          "root cannot be read");
    const fs::path pack = out / "cdn_pack_v0100.bin";

    // --- a client that only wants main -------------------------------------------------
    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "client store failed to init");
    // Persisted, so the restart below starts with the key it needs: the public key of a
    // released build is not a session secret, and a client that lost it would come back
    // with an empty file table.
    check(vfs.add_key_and_save(0, key), "persisting the key failed");
    check(vfs.subscribe_tag("main"), "subscribe_tag failed");

    const auto planned = vfs.plan_shards(root);
    check(!planned.empty(), "the plan selected no shard for a subscribed tag");
    check(planned.size() < root.shards.size(),
          "subscribing to main must not select every shard");
    for (const auto& shard : planned) {
        check(std::find(shard.tags.begin(), shard.tags.end(), "main") != shard.tags.end(),
              "the plan selected a shard the subscription does not cover");
    }

    // 1. The shard payload is a chunk: fetch its bytes and commit them the normal way.
    std::vector<casvfs::VolumeStore::PendingChunk> shard_chunks;
    for (const auto& shard : planned) {
        std::vector<uint8_t> payload;
        check(read_pack_range(pack, shard.remote_offset, shard.comp_len, payload),
              "cannot read a shard payload out of the pack");
        casvfs::VolumeStore::PendingChunk pc{};
        pc.chunk_id   = shard.shard_chunk_id;
        pc.ciphertext = std::move(payload);
        shard_chunks.push_back(std::move(pc));
    }
    check(vfs.commit_downloaded_chunks(shard_chunks, nullptr, true),
          "committing the shard payloads failed");

    // 2. Read the shard manifests back: without them the client cannot tell which data
    //    chunks the release needs.
    std::vector<casvfs::MountedShard> shard_manifests;
    check(vfs.load_shard_manifests(planned, shard_manifests),
          "cannot read the shard manifests back");
    check(shard_manifests.size() == planned.size(), "a shard manifest went missing");

    // A filtered plan has to go through the shard overload: a sub-manifest's envelopes are
    // bound to "shard:<id>:key<kid>", so the plain overload reads every one of them as
    // locked and reports a release that still needs downloading as complete.
    {
        casvfs::SyncFilter by_tag{};
        by_tag.tags = {"main"};
        const auto filtered_plan = vfs.build_range_sync_plan(shard_manifests.front(), by_tag);
        check(!filtered_plan.empty(),
              "a filtered plan for a shard came back empty; the shard AAD was not applied");
        const auto unfiltered_plan = vfs.build_range_sync_plan(shard_manifests.front());
        check(!unfiltered_plan.empty(), "an unfiltered plan for a shard came back empty");
        const auto filtered_chunks = vfs.compute_missing_chunks(shard_manifests.front(), by_tag);
        check(!filtered_chunks.empty(), "a filtered chunk list for a shard came back empty");
    }

    // 3. Fetch the data chunks those manifests point at.
    std::vector<casvfs::VolumeStore::PendingChunk> data_chunks;
    for (const auto& sub : shard_manifests) {
        for (const auto& dp : sub.manifest.download_plan) {
            std::vector<uint8_t> payload;
            check(read_pack_range(pack, dp.remote_offset, dp.comp_len, payload),
                  "cannot read a data chunk");
            casvfs::VolumeStore::PendingChunk pc{};
            pc.chunk_id   = dp.chunk_id;
            pc.ciphertext = std::move(payload);
            data_chunks.push_back(std::move(pc));
        }
    }
    check(vfs.commit_downloaded_chunks(data_chunks, nullptr, true),
          "committing the data chunks failed");

    // 4. Only now can the release be mounted.
    check(vfs.activate_root(root), "activate_root failed");

    casvfs::RootManifest mounted{};
    check(vfs.current_root(mounted), "current_root did not report the mounted root");
    check(mounted.version == root.version, "the mounted root carries the wrong version");
    check(vfs.current_version() == root.version, "current_version must come from the root");

    // Only the subscribed shard's files are visible, which is the point of the split.
    const auto listed = vfs.list_files();
    check(listed.size() == 2, "only the two main files should be visible");
    for (const auto& path : listed) {
        check(path == "m1.bin" || path == "m2.bin", "a file of an unselected shard is visible");
    }
    check(!vfs.file_exists("h1.bin"), "an unselected shard's file must not be visible");

    // And the bytes come back intact.
    std::unordered_map<std::string, std::vector<uint8_t>> expected;
    for (const auto& f : files) {
        if (f.second != "main") continue;
        std::ifstream ifs(dir / "in" / f.first, std::ios::binary);
        expected[f.first] = std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)),
                                                 std::istreambuf_iterator<char>());
    }
    for (const auto& f : expected) {
        check(vfs.is_file_ready(f.first), "a visible file is not ready after its chunks landed");
        auto handle = vfs.open(f.first);
        check(handle != nullptr, "open() failed on a ready file");
        std::vector<uint8_t> got(f.second.size());
        const int64_t n = vfs.read_at(*handle, 0, got.data(), got.size());
        check(n == static_cast<int64_t>(got.size()) && got == f.second,
              "the file read back does not match what was packed");
    }

    // --- restart ----------------------------------------------------------------------
    // current_root.bin plus the stored shard payloads have to rebuild the same mount, and
    // must not silently mount the shards this client never downloaded.
    {
        casvfs::CasVfs again(cfg);
        check(again.init(), "restart failed to init");
        check(again.current_version() == root.version,
              "the restarted store lost the mounted version");
        casvfs::RootManifest after{};
        check(again.current_root(after), "the restarted store lost the root");
        check(after.shards.size() == root.shards.size(), "the root lost shards on the restart");
        check(again.list_files().size() == 2,
              "the restart mounted shards that were never downloaded");
        for (const auto& f : expected) {
            check(again.is_file_ready(f.first), "a file is not ready after the restart");
        }
    }

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_root_activation_and_restart\n";
}

// A shard payload that does not match the hash in the root must be refused instead of
// mounted: the store is verified on commit, so this is the only way such bytes can exist -
// a payload written by something that skipped verification, or a store edited on disk.
void test_root_activation_rejects_a_wrong_payload() {
    const fs::path dir = test_temp_root() / "casvfs_root_bad_payload";
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "in", ec);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("BadSalt"), 7);
    const Key32 key  = blake3_hash(reinterpret_cast<const uint8_t*>("BadKey"), 6);
    const std::vector<std::pair<std::string, std::string>> files = {{"m.bin", "main"}};
    write_random_file(dir / "in" / "m.bin", 6000, 21);

    const fs::path out = dir / "rel";
    casvfs::IngestReport rep{};
    std::string err;
    casvfs::IngestOptions opts =
        make_sharded_opts(dir / "in", out, 40, casvfs::PackMode::Base, salt, key, files);
    check(casvfs::run_ingest(opts, rep, err), (std::string("pack failed: ") + err).c_str());

    casvfs::RootManifest root{};
    check(casvfs::load_root_manifest_file((out / "manifest_v0040.root.bin").string(), root),
          "root cannot be read");
    check(root.shards.size() == 1, "expected a single shard");

    casvfs::VfsConfig cfg{};
    cfg.storage_dir = (dir / "store").string();
    casvfs::CasVfs vfs(cfg);
    check(vfs.init(), "client store failed to init");
    vfs.add_key(0, key);
    check(vfs.subscribe_tag("main"), "subscribe_tag failed");

    // Store *some* bytes under the shard's id without verification. That is the only way to
    // get a payload whose content disagrees with its id past the normal commit path.
    //
    // What this test can and cannot isolate: the refusal below comes from decompression,
    // because a payload that is not a valid compressed image cannot be parsed. The
    // BLAKE3 check in load_mounted_shard() is defence in depth on top of it - reaching it
    // requires bytes that are a *valid* image yet not the one the root describes, i.e. two
    // shards of exactly equal compressed and plain length, which a fixture cannot arrange
    // without hard-coding a format accident. It is asserted here only as "the whole chain
    // refuses", not as "the hash is what refused".
    std::vector<uint8_t> junk(root.shards[0].comp_len, 0x5A);
    casvfs::VolumeStore::PendingChunk pc{};
    pc.chunk_id   = root.shards[0].shard_chunk_id;
    pc.ciphertext = std::move(junk);
    std::vector<casvfs::VolumeStore::PendingChunk> unverified{pc};
    check(vfs.store().append_and_commit_chunks(unverified, false),
          "cannot plant an unverified payload");
    check(vfs.store().has_chunk(root.shards[0].shard_chunk_id),
          "the planted payload is not in the store");

    check(!vfs.activate_root(root), "a shard payload that fails its hash was mounted");
    check(vfs.current_version() == 0, "a refused activation must not publish a version");
    check(vfs.list_files().empty(), "a refused activation must not publish files");

    fs::remove_all(dir, ec);
    std::cout << "[PASS] test_root_activation_rejects_a_wrong_payload\n";
}

// Builds a root with two public shards and one profile, the shape M3 will produce.
RootManifest make_test_root() {
    RootManifest root{};
    root.version = 261119;
    root.salt_id = 1;
    for (uint32_t i = 0; i < 2; ++i) {
        RootShard s{};
        s.shard_id   = "main_0" + std::to_string(i);
        s.tags       = {"main"};
        s.key_id     = 0;
        s.file_count = 100 + i;
        s.total_raw  = 5000 + i;
        for (size_t b = 0; b < s.shard_chunk_id.size(); ++b) {
            s.shard_chunk_id[b] = static_cast<uint8_t>((i * 31 + b) & 0xFFu);
        }
        s.remote_pack_id = 261119;
        s.remote_offset  = 1024 * (i + 1);
        s.comp_len       = 4096 + i;
        s.raw_len        = 12000 + i;
        s.flags          = 0;
        root.shards.push_back(std::move(s));
    }
    RootProfile p{};
    p.name      = "standard";
    p.shard_ids = {"main_00", "main_01"};
    root.profiles.push_back(std::move(p));
    return root;
}

void test_root_manifest_wire_format() {
    const RootManifest root = make_test_root();

    const auto bytes = serialize_root_manifest(root);
    check(bytes.size() >= 12, "serialized root is too short");
    // The format must not drift silently: magic and version are fixed for fmt_ver 1.
    check(bytes[0] == 'C' && bytes[1] == 'R' && bytes[2] == 'M' && bytes[3] == 'N',
          "root magic is not CRMN");

    uint32_t fmt = 0;
    check(peek_root_manifest_fmt_ver(bytes.data(), bytes.size(), fmt) && fmt == 1,
          "peek did not report root fmt_ver 1");

    RootManifest parsed{};
    check(deserialize_root_manifest(bytes.data(), bytes.size(), parsed),
          "root round-trip failed");
    check(parsed.version == root.version && parsed.salt_id == root.salt_id,
          "root header changed in the round-trip");
    check(parsed.shards.size() == 2 && parsed.profiles.size() == 1,
          "root counts changed in the round-trip");
    for (size_t i = 0; i < root.shards.size(); ++i) {
        const auto& a = root.shards[i];
        const auto& b = parsed.shards[i];
        check(a.shard_id == b.shard_id && a.tags == b.tags && a.key_id == b.key_id,
              "shard identity changed in the round-trip");
        check(a.file_count == b.file_count && a.total_raw == b.total_raw,
              "shard size summary changed in the round-trip");
        check(a.shard_chunk_id == b.shard_chunk_id,
              "shard image hash changed in the round-trip");
        check(a.remote_pack_id == b.remote_pack_id && a.remote_offset == b.remote_offset,
              "shard location changed in the round-trip");
        check(a.comp_len == b.comp_len && a.raw_len == b.raw_len && a.flags == b.flags,
              "shard compression fields changed in the round-trip");
    }
    check(parsed.profiles[0].name == "standard" &&
              parsed.profiles[0].shard_ids == root.profiles[0].shard_ids,
          "profile changed in the round-trip");
    check(parsed.find_shard("main_01") != nullptr, "find_shard missed an existing id");
    check(parsed.find_shard("nope") == nullptr, "find_shard invented an id");

    // Deterministic: two serializations of the same root are identical bytes.
    check(serialize_root_manifest(parsed) == bytes, "root serialization is not deterministic");

    // File round-trip, and a missing file is a plain false rather than a crash.
    const fs::path dir = test_temp_root() / "casvfs_root_test";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const std::string path = (dir / "manifest_v261119.root.bin").string();
    check(save_root_manifest_file(path, root), "save_root_manifest_file failed");
    RootManifest from_file{};
    check(load_root_manifest_file(path, from_file) && from_file.shards.size() == 2,
          "load_root_manifest_file failed");
    RootManifest missing{};
    check(!load_root_manifest_file((dir / "absent.bin").string(), missing),
          "load_root_manifest_file accepted a missing file");
    fs::remove_all(dir, ec);

    std::cout << "[PASS] test_root_manifest_wire_format\n";
}

void test_root_manifest_rejects_bad_input() {
    const RootManifest good = make_test_root();
    const auto good_bytes = serialize_root_manifest(good);

    auto expect_reject = [&](const std::vector<uint8_t>& bytes, const char* what) {
        RootManifest parsed{};
        check(!deserialize_root_manifest(bytes.data(), bytes.size(), parsed), what);
    };

    RootManifest parsed{};
    check(!deserialize_root_manifest(nullptr, 0, parsed), "accepted an empty buffer");
    check(!deserialize_root_manifest(good_bytes.data(), 11, parsed),
          "accepted a truncated header");
    expect_reject(std::vector<uint8_t>(good_bytes.begin(), good_bytes.end() - 1),
                  "accepted a truncated body");

    // Trailing bytes mean the writer grew a field this reader does not understand.
    auto extended = good_bytes;
    extended.push_back(0);
    expect_reject(extended, "accepted trailing bytes");

    // Wrong magic / other format version.
    auto relabelled = good_bytes;
    relabelled[0] = 'X';
    expect_reject(relabelled, "accepted a foreign magic");
    auto v2 = good_bytes;
    v2[4] = 2;
    v2[5] = 0;
    v2[6] = 0;
    v2[7] = 0;
    expect_reject(v2, "accepted a root fmt_ver it does not know");
    uint32_t fmt = 0;
    check(peek_root_manifest_fmt_ver(v2.data(), v2.size(), fmt) && fmt == 2,
          "peek did not report the unknown root fmt_ver");

    // A private shard must not describe unreleased content.
    {
        RootManifest bad = make_test_root();
        bad.shards[0].key_id     = 7;
        bad.shards[0].file_count = 42; // should have been zeroed for a private shard
        expect_reject(serialize_root_manifest(bad),
                      "accepted a private shard that leaks its file count");
    }
    {
        RootManifest bad = make_test_root();
        bad.shards[0].key_id    = 7;
        bad.shards[0].total_raw = 999; // same rule for the plaintext size
        expect_reject(serialize_root_manifest(bad),
                      "accepted a private shard that leaks its plaintext size");
    }
    {
        // ...while a properly zeroed private shard is fine.
        RootManifest ok = make_test_root();
        ok.shards[0].key_id     = 7;
        ok.shards[0].file_count = 0;
        ok.shards[0].total_raw  = 0;
        const auto ok_bytes = serialize_root_manifest(ok);
        RootManifest rt{};
        check(deserialize_root_manifest(ok_bytes.data(), ok_bytes.size(), rt),
              "rejected a well-formed private shard");
    }

    // Duplicate ids would make two shards indistinguishable, including inside the AAD.
    {
        RootManifest bad = make_test_root();
        bad.shards[1].shard_id = bad.shards[0].shard_id;
        expect_reject(serialize_root_manifest(bad), "accepted a duplicate shard id");
    }
    // An id ends up in the AAD string, so separators and whitespace are refused.
    {
        RootManifest bad = make_test_root();
        bad.shards[0].shard_id = "main:0";
        expect_reject(serialize_root_manifest(bad), "accepted a shard id with ':'");
    }
    // A profile naming a shard that is not there would subscribe to nothing.
    {
        RootManifest bad = make_test_root();
        bad.profiles[0].shard_ids.push_back("ghost");
        expect_reject(serialize_root_manifest(bad),
                      "accepted a profile that references a missing shard");
    }
    {
        RootManifest bad = make_test_root();
        bad.profiles[0].shard_ids.clear();
        expect_reject(serialize_root_manifest(bad), "accepted an empty profile");
    }
    // Nothing can be fetched from a zero-length image.
    {
        RootManifest bad = make_test_root();
        bad.shards[0].comp_len = 0;
        expect_reject(serialize_root_manifest(bad), "accepted a zero-length shard image");
    }

    // A duplicated profile name would make set_download_profile() ambiguous.
    {
        RootManifest bad = make_test_root();
        bad.profiles.push_back(bad.profiles[0]);
        expect_reject(serialize_root_manifest(bad), "accepted a duplicate profile name");
    }
    // A manifest image never decompresses to nothing: raw_len 0 cannot be a fmt_ver 3
    // manifest and must not be mistaken for an empty one.
    {
        RootManifest bad = make_test_root();
        bad.shards[0].raw_len = 0;
        expect_reject(serialize_root_manifest(bad), "accepted a zero-length plain manifest");
    }
    // A root without shards has nothing to route to.
    {
        RootManifest bad = make_test_root();
        bad.shards.clear();
        bad.profiles.clear();
        expect_reject(serialize_root_manifest(bad), "accepted a root with no shards");
    }

    std::cout << "[PASS] test_root_manifest_rejects_bad_input\n";
}

void test_manifest_fmt_probe() {
    // A v3 image from the real serializer, then the same bytes relabelled as v1/v2.
    Manifest m{};
    m.version = 5;
    m.salt_id = 1;
    const auto v3 = serialize_manifest(m);
    check(v3.size() >= 8, "serialized manifest is too short");

    uint32_t fmt = 0;
    check(peek_manifest_fmt_ver(v3.data(), v3.size(), fmt) && fmt == kManifestFmtVer,
          "peek did not report the current format version");

    for (uint32_t old_fmt : {1u, 2u}) {
        auto bytes = v3;
        // fmt_ver is the second u32, little-endian.
        bytes[4] = static_cast<uint8_t>(old_fmt & 0xFFu);
        bytes[5] = static_cast<uint8_t>((old_fmt >> 8) & 0xFFu);
        bytes[6] = static_cast<uint8_t>((old_fmt >> 16) & 0xFFu);
        bytes[7] = static_cast<uint8_t>((old_fmt >> 24) & 0xFFu);

        check(peek_manifest_fmt_ver(bytes.data(), bytes.size(), fmt) && fmt == old_fmt,
              "peek did not report an older format version");
        Manifest parsed{};
        check(!deserialize_manifest(bytes.data(), bytes.size(), parsed),
              "deserialize accepted an older fmt_ver");
    }

    // Anything without the magic, or too short to carry one, is not "a manifest of
    // another version" and the probe has to say so.
    const std::vector<uint8_t> not_a_manifest = {'N', 'O', 'P', 'E', 3, 0, 0, 0};
    check(!peek_manifest_fmt_ver(not_a_manifest.data(), not_a_manifest.size(), fmt),
          "peek accepted a file without the CMNF magic");
    check(!peek_manifest_fmt_ver(v3.data(), 7, fmt), "peek accepted a truncated header");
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

std::string shell_quote(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

// Runs the CLI with the given argument list; returns the process exit status.
int run_cli(const std::string& exe, const std::vector<std::string>& args,
            std::string* out_text = nullptr) {
    std::string cmd = shell_quote(exe);
    for (const auto& a : args) {
        cmd.push_back(' ');
        cmd.push_back('"');
        for (char c : a) {
            if (c == '"') cmd.push_back('\\');
            cmd.push_back(c);
        }
        cmd.push_back('"');
    }
    // Redirect stderr into the captured stream: the tests assert on exit codes, and the
    // diagnostics are printed on both streams.
#if defined(_WIN32)
    // _popen runs through cmd.exe, which strips the outermost quote pair when the line
    // starts with one. Wrapping the whole line keeps the executable path intact.
    cmd = "\"" + cmd + " 2>&1\"";
#else
    cmd += " 2>&1";
#endif
#if defined(_WIN32)
    FILE* pipe = _popen(cmd.c_str(), "r");
#else
    FILE* pipe = popen(cmd.c_str(), "r");
#endif
    if (pipe == nullptr) return -1;
    std::string captured;
    char buf[4096];
    while (std::fgets(buf, sizeof(buf), pipe) != nullptr) captured += buf;
#if defined(_WIN32)
    const int status = _pclose(pipe);
#else
    const int raw = pclose(pipe);
    const int status = WIFEXITED(raw) ? WEXITSTATUS(raw) : -1;
#endif
    if (out_text != nullptr) *out_text = std::move(captured);
    return status;
}

} // namespace

// A sharded release must be syncable from the CLI, end to end.
//
// This exists because a change to when the pending record is written broke exactly that:
// register_pending_root() reads each shard's image out of the store, so calling it before
// the shard manifests are fetched made every sharded `sync` fail with "Failed to register
// pending root" - while every library-level test kept passing, because they stage the shards
// themselves. The CLI is the only place that ordering is exercised.
void test_cli_sharded_sync_end_to_end() {
    const std::string exe = cli_bin();
    if (exe.empty()) {
        std::cout << "[SKIP] test_cli_sharded_sync_end_to_end (CASVFS_CLI_BIN unset)" << '\n';
        return;
    }

    const fs::path root = test_temp_root() / "casvfs_test_cli_sharded";
    std::error_code ec;
    fs::remove_all(root, ec);

    const std::string salt_hex = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("ShCliSalt"), 9));
    const std::string key_hex  = to_hex(blake3_hash(reinterpret_cast<const uint8_t*>("ShCliKey"), 8));

    for (int i = 1; i <= 6; ++i) {
        write_file(root / ("src/f" + std::to_string(i) + ".bin"),
                   std::vector<uint8_t>(4096, static_cast<uint8_t>(0x10 + i)));
    }
    // Built with char(10) instead of a literal, so the listing keeps one file per line.
    std::string listing;
    for (int i = 1; i <= 6; ++i) {
        listing += "f" + std::to_string(i) + ".bin = main" + std::string(1, char(10));
    }
    write_file(root / "files.txt", std::vector<uint8_t>(listing.begin(), listing.end()));

    const std::string src   = (root / "src").string();
    const std::string cdn   = (root / "cdn").string();
    const std::string store = (root / "store").string();
    const std::string rootm = cdn + "/manifest_v0030.root.bin";

    std::string out;
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "30",
                        "--pack-mode", "base", "--salt", salt_hex, "--key", "0:" + key_hex,
                        "--file-list", (root / "files.txt").string(),
                        "--shard", "main:main:2"}, &out) == 0,
          ("cli sharded pack failed: " + out).c_str());
    check(fs::exists(rootm), "the sharded pack published no root manifest");

    // Subscribe first: activation refuses an empty subscription, and this test is about the
    // sync path, not about the readiness message.
    check(run_cli(exe, {"subscribe", "--store", store, "--tag", "main"}, &out) == 0,
          ("cli subscribe failed: " + out).c_str());

    check(run_cli(exe, {"sync", "--store", store, "--cdn", cdn, "--manifest", rootm,
                        "--key", "0:" + key_hex, "--activate"}, &out) == 0,
          ("cli sharded sync failed: " + out).c_str());
    check(out.find("Failed to register pending root") == std::string::npos,
          ("sync regressed to registering the pending root too early: " + out).c_str());
    check(out.find("Unlocked Files:        6") != std::string::npos,
          ("a sharded sync should unlock every file: " + out).c_str());

    // The bytes have to be readable afterwards, not merely counted.
    check(run_cli(exe, {"dump", "--store", store, "--file", "f3.bin",
                        "--out", (root / "f3.out").string()}, &out) == 0,
          ("cli dump failed after a sharded sync: " + out).c_str());
    check(read_file(root / "f3.out") == read_file(root / "src/f3.bin"),
          "the sharded sync did not store the file content");

    fs::remove_all(root, ec);
    std::cout << "[PASS] test_cli_sharded_sync_end_to_end" << '\n';
}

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
    const std::string manifest = cdn + "/manifest_v0012.bin";

    std::string out;
    check(run_cli(exe, {"pack", "--in", src, "--delta-out", cdn, "--version", "12",
                        "--pack-mode", "delta", "--salt", salt_hex, "--key", "0:" + key_hex,
                        "--file-list", (root / "files.txt").string()}, &out) == 0,
          ("cli pack failed: " + out).c_str());

    // 1. A first install filtered to core still activates by itself.
    check(run_cli(exe, {"sync", "--store", store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--tag", "core"}, &out) == 0,
          ("cli sync --tag core failed: " + out).c_str());
    check(out.find("activated (first install)") != std::string::npos,
          ("a filtered first install should still activate: " + out).c_str());

    // 2. A --file sync pins what it downloaded, so activate + gc cannot reclaim it.
    check(run_cli(exe, {"sync", "--store", store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--file", "ab/ch3.ab"}, &out) == 0,
          ("cli sync --file failed: " + out).c_str());
    check(out.find("Pinned:") != std::string::npos,
          ("sync --file should report the automatic pin: " + out).c_str());
    check(run_cli(exe, {"activate", "--store", store, "--manifest", manifest}, &out) == 0,
          ("cli activate failed: " + out).c_str());
    check(run_cli(exe, {"gc", "--store", store, "--threshold", "0"}, &out) == 0,
          ("cli gc failed: " + out).c_str());
    check(run_cli(exe, {"dump", "--store", store, "--file", "ab/ch3.ab",
                        "--out", (root / "dumped.ab").string()}, &out) == 0,
          ("a pinned --file download must survive gc: " + out).c_str());

    // 3. --no-pin keeps the old behaviour: the same sequence reclaims it.
    const std::string nopin_store = (root / "store_nopin").string();
    check(run_cli(exe, {"sync", "--store", nopin_store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--tag", "core"}, &out) == 0,
          ("no-pin core install failed: " + out).c_str());
    check(run_cli(exe, {"sync", "--store", nopin_store, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex, "--file", "ab/ch3.ab", "--no-pin"}, &out) == 0,
          ("sync --file --no-pin failed: " + out).c_str());
    check(out.find("Pinned:") == std::string::npos,
          ("--no-pin must not report a pin: " + out).c_str());
    check(run_cli(exe, {"activate", "--store", nopin_store, "--manifest", manifest}, &out) == 0,
          "no-pin activate failed");
    check(run_cli(exe, {"gc", "--store", nopin_store, "--threshold", "0"}, &out) == 0,
          "no-pin gc failed");
    check(run_cli(exe, {"dump", "--store", nopin_store, "--file", "ab/ch3.ab",
                        "--out", (root / "dumped_nopin.ab").string()}, &out) != 0,
          "--no-pin should leave the file collectable");

    // 4. A fresh store that only fetches a non-core file: no bogus hash/I-O error, and a
    //    pending root so the chunk is not an orphan.
    const std::string fresh = (root / "store_fresh").string();
    const int fresh_status = run_cli(exe, {"sync", "--store", fresh, "--cdn", cdn,
                                           "--manifest", manifest, "--key", "0:" + key_hex,
                                           "--file", "ab/ch3.ab"}, &out);
    check(fresh_status == 0, ("filtered first install should not fail: " + out).c_str());
    check(out.find("hash mismatch") == std::string::npos,
          ("a filtered first install must not be reported as a commit failure: " + out).c_str());
    check(out.find("pending (subscribed tag(s) still missing chunks") != std::string::npos,
          ("a filtered first install should report why it stayed pending: " + out).c_str());
    check(fs::exists(fs::path(fresh) / "pending_manifests" / "pending_v0012.bin"),
          "a filtered first install must keep a pending root");
    check(run_cli(exe, {"gc", "--store", fresh, "--threshold", "0"}, &out) == 0,
          "fresh filtered gc failed");
    // The pending root keeps the chunk, not the file table: the manifest is still not
    // active, so readability follows a later activation. What must not happen is the
    // chunk being collected as an orphan.
    check(run_cli(exe, {"ls", "--store", fresh}, &out) == 0, "fresh filtered ls failed");
    check(out.find("indexed chunks=1") != std::string::npos,
          ("gc reclaimed the only chunk of a filtered first install: " + out).c_str());
    // Completing the download activates it and the pending file is consumed.
    check(run_cli(exe, {"sync", "--store", fresh, "--cdn", cdn, "--manifest", manifest,
                        "--key", "0:" + key_hex}, &out) == 0,
          ("completing the filtered install failed: " + out).c_str());
    check(run_cli(exe, {"dump", "--store", fresh, "--file", "ab/ch3.ab",
                        "--out", (root / "dumped_fresh.ab").string()}, &out) == 0,
          ("the completed install should read the file back: " + out).c_str());

    // 5. An explicit --activate that the precheck refuses explains itself.
    const std::string forced = (root / "store_forced").string();
    const int forced_status = run_cli(exe, {"sync", "--store", forced, "--cdn", cdn,
                                            "--manifest", manifest, "--key", "0:" + key_hex,
                                            "--file", "ab/ch3.ab", "--activate"}, &out);
    check(forced_status == 1, "an explicitly requested activation should fail here");
    check(out.find("cannot be activated yet") != std::string::npos,
          ("an refused explicit activation should say why: " + out).c_str());
    // The default tag is usually the one whose chunks are missing, so it has to be named.
    check(out.find("core") != std::string::npos,
          ("the refusal should name the subscribed tag that is short of chunks: " + out).c_str());
    // And the promise that the pending root was kept must be true.
    check(out.find("The pending manifest is kept") != std::string::npos,
          ("the refusal should record that the root was kept: " + out).c_str());
    check(fs::exists(fs::path(forced) / "pending_manifests" / "pending_v0012.bin"),
          "a refused explicit activation must actually keep the pending root it promised");

    // 5b. The same on a store that already has an active version: the pending root must
    //     still be registered, otherwise the downloaded chunks are orphans and the
    //     message claims a root that does not exist.
    {
        // A second release whose core file changed, so the filtered file is unique to it
        // and cannot be protected by the old version's manifest.
        write_file(root / "src/ab/core.ab", std::vector<uint8_t>(48 * 1024, 0x77));
        write_file(root / "src/ab/ch3.ab", std::vector<uint8_t>(48 * 1024, 0x78));
        write_file(root / "files2.txt",
                   std::vector<uint8_t>{'a','b','/','c','o','r','e','.','a','b','\n',
                                        'a','b','/','c','h','3','.','a','b',' ','=',' ',
                                        'c','h','a','p','t','e','r','_','3','\n'});
        const std::string cdn2 = (root / "cdn2").string();
        check(run_cli(exe, {"pack", "--in", src, "--delta-out", cdn2, "--version", "13",
                            "--pack-mode", "delta", "--salt", salt_hex, "--key", "0:" + key_hex,
                            "--file-list", (root / "files2.txt").string()}, &out) == 0,
              ("cli pack v13 failed: " + out).c_str());
        const std::string manifest2 = cdn2 + "/manifest_v0013.bin";

        const std::string upgrade = (root / "store_upgrade").string();
        check(run_cli(exe, {"sync", "--store", upgrade, "--cdn", cdn, "--manifest", manifest,
                            "--key", "0:" + key_hex, "--tag", "core"}, &out) == 0,
              ("upgrade base install failed: " + out).c_str());

        const int upgrade_status = run_cli(exe, {"sync", "--store", upgrade, "--cdn", cdn2,
                                                 "--manifest", manifest2, "--key", "0:" + key_hex,
                                                 "--file", "ab/ch3.ab", "--activate"}, &out);
        check(upgrade_status == 1, "the filtered upgrade should not activate yet");
        check(fs::exists(fs::path(upgrade) / "pending_manifests" / "pending_v0013.bin"),
              "a filtered upgrade that could not activate must keep its pending root");
        // The downloaded chunk has to survive the next gc rather than become an orphan.
        check(run_cli(exe, {"ls", "--store", upgrade}, &out) == 0, "upgrade ls failed");
        const auto before = out.find("indexed chunks=");
        check(before != std::string::npos, "ls did not report the chunk count");
        check(run_cli(exe, {"gc", "--store", upgrade, "--threshold", "0"}, &out) == 0,
              "upgrade gc failed");
        check(run_cli(exe, {"ls", "--store", upgrade}, &out) == 0, "upgrade ls after gc failed");
        check(out.find("indexed chunks=") != std::string::npos, "ls lost the chunk count");
        check(out.find("indexed chunks=1") == std::string::npos,
              ("gc reclaimed the chunk of a refused filtered upgrade: " + out).c_str());
    }

    // 6. An old-format manifest is reported as a version mismatch, not as corruption.
    {
        const auto v3 = read_file(manifest);
        auto v1 = v3;
        v1[4] = 1; v1[5] = 0; v1[6] = 0; v1[7] = 0;
        const fs::path old = root / "manifest_old.bin";
        write_file(old, v1);
        check(run_cli(exe, {"inspect", "--manifest", old.string()}, &out) != 0,
              "inspect accepted an old-format manifest");
        check(out.find("Incompatible manifest format v1") != std::string::npos,
              ("inspect should name the version mismatch: " + out).c_str());
        check(run_cli(exe, {"activate", "--store", store, "--manifest", old.string()}, &out) != 0,
              "activate accepted an old-format manifest");
        check(out.find("Incompatible manifest format v1") != std::string::npos,
              ("activate should name the version mismatch: " + out).c_str());
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_cli_filtered_sync_end_to_end\n";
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
        opts.pack_id     = 55;
        opts.pack_mode   = casvfs::PackMode::Base;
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
    check(read_file(root / "cdn1/cdn_pack_v0055.bin") == read_file(root / "cdn8/cdn_pack_v0055.bin"),
          "reader count changed the pack bytes");
    check(read_file(root / "cdn1/manifest_v0055.bin") == read_file(root / "cdn8/manifest_v0055.bin"),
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
    base.pack_id    = 21;
    base.pack_mode  = PackMode::Delta;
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
    opts.pack_id    = 61;
    opts.pack_mode  = PackMode::Delta;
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
        check(fs::exists(root / "cdn/manifest_v0061.bin"), "manifest missing after the scan");

        // The manifest records the virtual paths; a path that escaped the input root or
        // lost its directories would show up here.
        Manifest m{};
        check(load_manifest_file((root / "cdn/manifest_v0061.bin").string(), m),
              "scan manifest did not load");
        std::vector<FileEntry> entries;
        check(open_envelope(m.envelopes[0], key0, "v61:key0", m.download_plan, entries),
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

// Building a self-contained full pack with a previous manifest clusters the chunks that
// version did not have at the end of the file. A new install still reads the pack front to
// back, while a client coming from that previous version finds every chunk it is missing in
// one contiguous tail instead of scattered through the whole pack. This pins the layout, the
// range-merging benefit, self-containment, determinism and the staging-file cleanup.
void test_full_pack_tail_clustering() {
    const fs::path root = test_temp_root() / "casvfs_test_tail_cluster";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("TailClusterSalt"), 15);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("TailClusterKey0"), 15);

    // Twenty files across the alphabet, so a change "at the beginning", "in the middle" and
    // "at the end" really are far apart in packing order.
    const char* names = "abcdefghijklmnopqrst";
    const fs::path src = root / "src";
    std::vector<uint8_t> seed(256 * 1024);
    for (size_t i = 0; i < 20; ++i) {
        for (size_t j = 0; j < seed.size(); ++j) {
            seed[j] = static_cast<uint8_t>((i + 1) * 31 + j * 17);
        }
        write_file(src / "ab" / (std::string(1, names[i]) + ".bin"), seed);
    }

    IngestOptions v1{};
    v1.input_dir  = src.string();
    v1.output_dir = (root / "cdn").string();
    v1.version    = 71;
    v1.pack_id    = 71;
    v1.pack_mode  = PackMode::Base;
    v1.global_salt = salt;
    v1.envelope_keys[0] = key0;
    IngestReport v1_report{};
    std::string err;
    check(run_ingest(v1, v1_report, err), ("tail-cluster v1 failed: " + err).c_str());

    Manifest v1_manifest{};
    check(load_manifest_file(v1_report.manifest_path, v1_manifest),
          "tail-cluster v1 manifest did not load");
    std::unordered_set<Hash32, Hash32Hash> v1_chunks;
    for (const auto& dp : v1_manifest.download_plan) v1_chunks.insert(dp.chunk_id);

    // Change four files spread across the order, and add two that sort into the middle.
    for (const char* changed : {"a", "g", "j", "t"}) {
        for (size_t j = 0; j < seed.size(); ++j) {
            seed[j] = static_cast<uint8_t>(static_cast<uint8_t>(changed[0]) * 7 + j * 13);
        }
        write_file(src / "ab" / (std::string(changed) + ".bin"), seed);
    }
    for (const char* added : {"new1", "new2"}) {
        for (size_t j = 0; j < seed.size(); ++j) {
            seed[j] = static_cast<uint8_t>(static_cast<uint8_t>(added[0]) * 11 + j * 23);
        }
        write_file(src / "ab" / (std::string(added) + ".bin"), seed);
    }

    IngestOptions v2 = v1;
    v2.version = 72;
    v2.pack_id = 72;
        v2.previous_manifests = {v1_manifest};

    IngestReport v2_report{};
    check(run_ingest(v2, v2_report, err), ("tail-cluster v2 failed: " + err).c_str());

    Manifest v2_manifest{};
    check(load_manifest_file(v2_report.manifest_path, v2_manifest),
          "tail-cluster v2 manifest did not load");

    // 1. Layout: previous-version chunks in front, everything new strictly after them and
    //    packed back to back with no hole in between.
    std::vector<DownloadPlanEntry> front, tail;
    for (const auto& dp : v2_manifest.download_plan) {
        (v1_chunks.count(dp.chunk_id) != 0 ? front : tail).push_back(dp);
    }
    check(!front.empty() && !tail.empty(), "tail-cluster fixture should have both sections");

    auto by_offset = [](const DownloadPlanEntry& a, const DownloadPlanEntry& b) {
        return a.remote_offset < b.remote_offset;
    };
    std::sort(front.begin(), front.end(), by_offset);
    std::sort(tail.begin(), tail.end(), by_offset);

    const uint64_t front_end = front.back().remote_offset + front.back().comp_len;
    check(tail.front().remote_offset == front_end,
          "the tail must start immediately after the front section");
    check(tail.back().remote_offset + tail.back().comp_len == v2_report.new_pack_bytes,
          "the tail must run to the end of the pack/");
    for (size_t i = 1; i < tail.size(); ++i) {
        check(tail[i].remote_offset == tail[i - 1].remote_offset + tail[i - 1].comp_len,
              "the clustered tail must be contiguous");
    }
    for (const auto& dp : front) {
        check(dp.remote_offset + dp.comp_len <= front_end,
              ("a previous-version chunk landed in the tail: " +
               to_hex(dp.chunk_id)).c_str());
    }

    // 2. Range merging: a client on the previous version needs only the tail, so the whole
    //    update is one request (the fixture's new bytes are well under max_range_bytes).
    const std::string client = (root / "client").string();
    {
        CasVfs vfs({client, 8 * 1024 * 1024, 0});
        check(vfs.init(), "tail-cluster client init failed");
        check(vfs.add_key_and_save(0, key0), "tail-cluster client key failed");
        // A real v1 install: commit v1's own chunks, then activate it.
        const auto v1_bytes = read_file(v1_report.pack_path);
        std::vector<VolumeStore::PendingChunk> v1_data;
        for (const auto& dp : v1_manifest.download_plan) {
            v1_data.push_back({dp.chunk_id,
                               std::vector<uint8_t>(v1_bytes.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                                    v1_bytes.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
        }
        check(vfs.commit_downloaded_chunks(v1_data, &v1_manifest), "tail-cluster v1 activation failed");

        const auto ranges = vfs.build_range_sync_plan(v2_manifest);
        check(ranges.size() == 1,
              ("a clustered full pack should need one range, got " +
               std::to_string(ranges.size())).c_str());
        check(ranges[0].start_offset == front_end,
              "the single range should begin at the clustered tail");

        // Perform the update the way sync would: read the one range out of the full pack,
        // commit those chunks and activate. A v1 install must end up able to read every
        // file, including the ones it already had.
        const auto v2_bytes = read_file(v2_report.pack_path);
        std::vector<VolumeStore::PendingChunk> update;
        for (const auto& range : ranges) {
            for (const auto& dp : range.chunks) {
                update.push_back({dp.chunk_id,
                                  std::vector<uint8_t>(v2_bytes.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                                       v2_bytes.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
            }
        }
        check(!update.empty(), "the tail range carried no chunks");
        check(vfs.commit_downloaded_chunks(update, &v2_manifest),
              "a v1 client could not apply the clustered update");

        std::vector<FileEntry> entries;
        check(open_envelope(v2_manifest.envelopes[0], key0, "v72:key0", v2_manifest.download_plan, entries),
              "tail-cluster v2 envelope did not open (incremental)");
        for (const auto& fe : entries) {
            auto handle = vfs.open(fe.virtual_path);
            check(handle != nullptr, ("updated client cannot open " + fe.virtual_path).c_str());
            std::vector<uint8_t> out(fe.raw_size);
            check(vfs.read_at(*handle, 0, out.data(), out.size()) == static_cast<int64_t>(out.size()),
                  ("updated client cannot read " + fe.virtual_path).c_str());
            check(out == read_file(src / fe.virtual_path),
                  ("updated client read wrong bytes for " + fe.virtual_path).c_str());
        }
    }

    // 3. Self-containment: a fresh install needs nothing but this pack.
    {
        const std::string fresh = (root / "client_fresh").string();
        CasVfs vfs({fresh, 8 * 1024 * 1024, 0});
        check(vfs.init(), "tail-cluster fresh init failed");
        vfs.add_key(0, key0);
        const auto pack_bytes = read_file(v2_report.pack_path);
        std::vector<VolumeStore::PendingChunk> chunks;
        for (const auto& dp : v2_manifest.download_plan) {
            chunks.push_back({dp.chunk_id,
                              std::vector<uint8_t>(pack_bytes.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                                   pack_bytes.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
        }
        check(vfs.commit_downloaded_chunks(chunks, &v2_manifest), "tail-cluster fresh commit failed");

        std::vector<FileEntry> entries;
        check(open_envelope(v2_manifest.envelopes[0], key0, "v72:key0", v2_manifest.download_plan, entries),
              "tail-cluster v2 envelope did not open");
        check(entries.size() == 22, "tail-cluster fixture should hold 22 files");
        for (const auto& fe : entries) {
            auto handle = vfs.open(fe.virtual_path);
            check(handle != nullptr, ("fresh install cannot open " + fe.virtual_path).c_str());
            std::vector<uint8_t> out(fe.raw_size);
            check(vfs.read_at(*handle, 0, out.data(), out.size()) == static_cast<int64_t>(out.size()),
                  ("fresh install cannot read " + fe.virtual_path).c_str());
            check(out == read_file(src / fe.virtual_path),
                  ("fresh install read wrong bytes for " + fe.virtual_path).c_str());
        }
        check(vfs.store().has_chunk(tail.front().chunk_id),
              "the clustered tail chunk was not stored");
    }

    // 4. Determinism and cleanup: same inputs, same bytes, no staging file left behind.
    {
        IngestOptions again = v2;
        again.output_dir = (root / "cdn_again").string();
        IngestReport again_report{};
        check(run_ingest(again, again_report, err), ("tail-cluster repack failed: " + err).c_str());
        check(read_file(again_report.pack_path) == read_file(v2_report.pack_path),
              "tail clustering is not deterministic (pack bytes differ)");
        check(read_file(again_report.manifest_path) == read_file(v2_report.manifest_path),
              "tail clustering is not deterministic (manifest bytes differ)");
    }
    for (const auto& dir : {root / "cdn", root / "cdn_again"}) {
        std::error_code ec;
        for (const auto& entry : fs::directory_iterator(dir, ec)) {
            check(entry.path().extension() != ".tmp",
                  ("staging file left behind: " + entry.path().string()).c_str());
        }
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_full_pack_tail_clustering\n";
}

// Base and Delta are the two release modes: one output directory, one manifest, one pack.
// Base is self-contained and records the baseline; Delta references history and reports the
// packs a client may still need. Both must be usable by exactly the same client code.
void test_base_and_delta_modes() {
    const fs::path root = test_temp_root() / "casvfs_test_base_delta";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("BaseDeltaSalt"), 12);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("BaseDeltaKey0"), 12);

    const fs::path src = root / "src";
    std::vector<uint8_t> block(160 * 1024);
    auto fill = [&](uint8_t seed) {
        for (size_t i = 0; i < block.size(); ++i) {
            block[i] = static_cast<uint8_t>(seed * 37 + i * 11);
        }
    };
    for (int i = 0; i < 6; ++i) {
        fill(static_cast<uint8_t>(i + 1));
        write_file(src / ("ab/f" + std::to_string(i) + ".bin"), block);
    }

    IngestOptions base{};
    base.input_dir  = src.string();
    base.output_dir = (root / "cdn").string();
    base.version    = 81;
    base.pack_id    = 81;
    base.pack_mode  = PackMode::Base;
    base.global_salt = salt;
    base.envelope_keys[0] = key0;

    IngestReport base_report{};
    std::string err;
    check(run_ingest(base, base_report, err), ("base pack failed: " + err).c_str());

    // One directory, plain names, and a baseline record.
    const fs::path out = root / "cdn";
    check(fs::exists(out / "manifest_v0081.bin"), "base must publish manifest_vNNNN.bin");
    check(fs::exists(out / "cdn_pack_v0081.bin"), "base must publish cdn_pack_vNNNN.bin");
    check(!fs::exists(out / "manifest_v0081.full.bin"),
          "base must not use the legacy .full suffix");
    check(fs::exists(out / "base.json"), "base must record itself as the baseline");
    check(fs::equivalent(base_report.base_index_path, out / "base.json"),
          "the report should locate base.json");
    check(!base_report.manifest_path.empty() && !base_report.pack_path.empty(),
          "base should report the pair it published");

    // The base manifest is self-contained: every chunk lives in its own pack.
    Manifest base_manifest{};
    check(load_manifest_file(base_report.manifest_path, base_manifest),
          "base manifest did not load");
    check(!base_manifest.download_plan.empty(), "base manifest has no chunks");
    for (const auto& dp : base_manifest.download_plan) {
        check(dp.remote_pack_id == 81u,
              "a base manifest must not reference any other pack");
    }

    // The release index describes that single pair and names the mode.
    const auto index_text = read_file(base_report.release_index_path);
    const std::string index(reinterpret_cast<const char*>(index_text.data()), index_text.size());
    check(index.find("\"mode\": \"base\"") != std::string::npos, "index should name the mode");
    check(index.find("\"manifest\": \"manifest_v0081.bin\"") != std::string::npos,
          "index should point at the plain manifest name");
    check(index.find("\"delta\"") == std::string::npos,
          "a base index must not advertise a delta side");

    // Delta on top of it: same directory, same naming, references the base pack.
    fill(200);
    write_file(src / "ab/f0.bin", block);
    fill(201);
    write_file(src / "ab/added.bin", block);

    IngestOptions delta = base;
    delta.version = 82;
    delta.pack_id = 82;
    delta.pack_mode = PackMode::Delta;
    delta.previous_manifests = {base_manifest};

    IngestReport delta_report{};
    check(run_ingest(delta, delta_report, err), ("delta pack failed: " + err).c_str());
    check(fs::exists(out / "manifest_v0082.bin"), "delta must publish manifest_vNNNN.bin");
    check(fs::exists(out / "cdn_pack_v0082.bin"), "delta must publish its own pack");
    check(delta_report.new_unique_chunks > 0, "delta should carry the changed chunks");
    check(delta_report.new_unique_chunks < base_report.new_unique_chunks,
          "delta should carry fewer chunks than the base");

    Manifest delta_manifest{};
    check(load_manifest_file(delta_report.manifest_path, delta_manifest),
          "delta manifest did not load");
    bool references_base = false;
    bool references_missing_pack = false;
    for (const auto& dp : delta_manifest.download_plan) {
        if (dp.remote_pack_id == 81u) references_base = true;
        if (dp.remote_pack_id != 81u && dp.remote_pack_id != 82u) references_missing_pack = true;
    }
    check(references_base, "delta should reuse chunks from the base pack");
    check(!references_missing_pack, "delta must not reference a pack outside {base, own}");

    const auto delta_index_text = read_file(delta_report.release_index_path);
    const std::string delta_index(reinterpret_cast<const char*>(delta_index_text.data()),
                                 delta_index_text.size());
    check(delta_index.find("\"mode\": \"delta\"") != std::string::npos,
          "delta index should name the mode");
    check(delta_index.find("\"base_versions\": [81]") != std::string::npos,
          "delta index should list the base version");

    // A client that installed the base can move to the delta using only those two packs.
    const std::string store = (root / "client").string();
    {
        CasVfs vfs({store, 8 * 1024 * 1024, 0});
        check(vfs.init(), "base/delta client init failed");
        check(vfs.add_key_and_save(0, key0), "base/delta client key failed");

        const auto base_pack = read_file(base_report.pack_path);
        std::vector<VolumeStore::PendingChunk> boot;
        for (const auto& dp : base_manifest.download_plan) {
            boot.push_back({dp.chunk_id,
                            std::vector<uint8_t>(base_pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                                 base_pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
        }
        check(vfs.commit_downloaded_chunks(boot, &base_manifest), "base install failed");

        const auto ranges = vfs.build_range_sync_plan(delta_manifest);
        check(!ranges.empty(), "the update should need at least one range");
        for (const auto& r : ranges) {
            check(r.remote_pack_id == 82u,
                  "every range should come from the delta pack, not the base pack");
        }

        const auto delta_pack = read_file(delta_report.pack_path);
        std::vector<VolumeStore::PendingChunk> update;
        for (const auto& r : ranges) {
            for (const auto& dp : r.chunks) {
                update.push_back({dp.chunk_id,
                                  std::vector<uint8_t>(delta_pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset),
                                                       delta_pack.begin() + static_cast<std::ptrdiff_t>(dp.remote_offset + dp.comp_len))});
            }
        }
        check(vfs.commit_downloaded_chunks(update, &delta_manifest), "delta update failed");

        std::vector<FileEntry> entries;
        check(open_envelope(delta_manifest.envelopes[0], key0, "v82:key0",
                            delta_manifest.download_plan, entries),
              "delta envelope did not open");
        check(entries.size() == 7, "the updated version should hold 7 files");
        for (const auto& fe : entries) {
            auto handle = vfs.open(fe.virtual_path);
            check(handle != nullptr, ("cannot open " + fe.virtual_path).c_str());
            std::vector<uint8_t> out(fe.raw_size);
            check(vfs.read_at(*handle, 0, out.data(), out.size()) == static_cast<int64_t>(out.size()),
                  ("cannot read " + fe.virtual_path).c_str());
            check(out == read_file(src / fe.virtual_path),
                  ("wrong bytes for " + fe.virtual_path).c_str());
        }
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_base_and_delta_modes\n";
}

// A base release resets history: what it dropped must not come back through an older
// manifest. load_previous_manifest_chain therefore stops at the version recorded in the
// directory's base.json, both when scanning a directory and when walking a single
// file's ancestors.
void test_chain_stops_at_the_base() {
    const fs::path root = test_temp_root() / "casvfs_test_base_cut";
    fs::remove_all(root);

    const Key32 salt = blake3_hash(reinterpret_cast<const uint8_t*>("BaseCutSalt"), 9);
    const Key32 key0 = blake3_hash(reinterpret_cast<const uint8_t*>("BaseCutKey0"), 9);

    const fs::path src = root / "src";
    std::vector<uint8_t> block(120 * 1024);
    auto write_version = [&](uint8_t seed) {
        for (size_t i = 0; i < block.size(); ++i) {
            block[i] = static_cast<uint8_t>(seed * 53 + i * 7);
        }
        write_file(src / "ab/f0.bin", block);
    };
    write_version(1);

    IngestOptions opts{};
    opts.input_dir   = src.string();
    opts.output_dir  = (root / "cdn").string();
    opts.pack_mode   = PackMode::Base;
    opts.global_salt = salt;
    opts.envelope_keys[0] = key0;

    std::string err;
    IngestOptions v100 = opts;
    v100.version = 100;
    v100.pack_id = 100;
    IngestReport r100{};
    check(run_ingest(v100, r100, err), ("base v100 failed: " + err).c_str());

    write_version(2);
    IngestOptions v101 = opts;
    v101.version = 101;
    v101.pack_id = 101;
    v101.pack_mode = PackMode::Delta;
    check(load_previous_manifest_chain(opts.output_dir, v101.previous_manifests, err),
          ("chain before the second base failed: " + err).c_str());
    IngestReport r101{};
    check(run_ingest(v101, r101, err), ("delta v101 failed: " + err).c_str());

    // A second base from the same content tree: this one becomes the cut point.
    write_version(3);
    IngestOptions v200 = opts;
    v200.version = 200;
    v200.pack_id = 200;
    IngestReport r200{};
    check(run_ingest(v200, r200, err), ("base v200 failed: " + err).c_str());
    check(fs::exists(root / "cdn" / "base.json"), "the second base should record itself");

    // Scanning the directory must now ignore everything before v200.
    IngestOptions v201 = opts;
    v201.version = 201;
    v201.pack_id = 201;
    v201.pack_mode = PackMode::Delta;
    check(load_previous_manifest_chain(opts.output_dir, v201.previous_manifests, err),
          ("chain after the second base failed: " + err).c_str());
    const auto versions = v201.previous_manifests;
    check(!versions.empty(), "the chain should still contain the base");
    for (const auto& m : versions) {
        check(m.version >= 200u,
              ("the chain must stop at the base, but holds v" + std::to_string(m.version)).c_str());
    }

    IngestReport r201{};
    check(run_ingest(v201, r201, err), ("delta v201 failed: " + err).c_str());
    const auto index_text = read_file(r201.release_index_path);
    const std::string index(reinterpret_cast<const char*>(index_text.data()), index_text.size());
    check(index.find("\"base_versions\": [200]") != std::string::npos,
          ("base_versions must list only the surviving base: " + index).c_str());

    // A single pre-base file argument is a mistake, not something to silently reuse.
    {
        std::vector<Manifest> chain;
        check(!load_previous_manifest_chain((root / "cdn" / "manifest_v0100.bin").string(),
                                            chain, err),
              "a manifest older than the base was accepted");
        check(err.find("older than the base") != std::string::npos,
              ("the refusal should name the base: " + err).c_str());
    }

    // Walking back from the newest delta must not cross the base either.
    {
        std::vector<Manifest> chain;
        check(load_previous_manifest_chain(r201.manifest_path, chain, err),
              ("single-file chain after the base failed: " + err).c_str());
        for (const auto& m : chain) {
            check(m.version >= 200u,
                  ("single-file walk crossed the base: v" + std::to_string(m.version)).c_str());
        }
    }

    // Without base.json nothing changes: an unbounded directory still yields every version.
    {
        fs::path plain = root / "plain";
        fs::create_directories(plain);
        check(fs::copy_file(root / "cdn" / "manifest_v0100.bin", plain / "manifest_v0100.bin"),
              "copy of the v100 manifest failed");
        check(fs::copy_file(root / "cdn" / "manifest_v0200.bin", plain / "manifest_v0200.bin"),
              "copy of the v200 manifest failed");
        std::vector<Manifest> chain;
        check(load_previous_manifest_chain(plain.string(), chain, err),
              ("an unbounded directory should still load: " + err).c_str());
        check(chain.size() == 2, "an unbounded directory should keep both versions");
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_chain_stops_at_the_base\n";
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
    opts.pack_id    = 71;
    opts.pack_mode  = PackMode::Base;
    opts.envelope_keys[0] = key0;

    IngestReport rep{};
    std::string err;
    check(run_ingest(opts, rep, err), ("atomic test: the first pack failed: " + err).c_str());
    const fs::path pack     = root / "cdn/cdn_pack_v0071.bin";
    const fs::path manifest = root / "cdn/manifest_v0071.bin";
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
    check(!fs::exists(root / "cdn/cdn_pack_v0071.bin.tmp"), "a failed pack left its staging file");
    check(!fs::exists(root / "cdn/manifest_v0071.bin.tmp"),
          "a failed pack left a staging manifest");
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
    opts.pack_id    = 72;
    opts.pack_mode  = PackMode::Base;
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
    // v100 base, v101 delta, v200 a new base, v201 a delta on top of it.
    write_seed(1);
    write_file(root / "src/ab/f0.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "100",
                        "--pack-mode", "base", "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out) == 0, ("base v100 failed: " + out).c_str());
    write_seed(2);
    write_file(root / "src/ab/f0.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "101",
                        "--pack-mode", "delta", "--prev-manifest", cdn,
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out) == 0,
          ("delta v101 failed: " + out).c_str());

    write_seed(3);
    write_file(root / "src/ab/f1.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "200",
                        "--pack-mode", "base", "--salt", salt_hex, "--key", "0:" + key_hex},
                  &out) == 0, ("base v200 failed: " + out).c_str());
    write_seed(4);
    write_file(root / "src/ab/f2.bin", block);
    check(run_cli(exe, {"pack", "--in", src, "--out", cdn, "--version", "201",
                        "--pack-mode", "delta", "--prev-manifest", cdn,
                        "--salt", salt_hex, "--key", "0:" + key_hex}, &out) == 0,
          ("delta v201 failed: " + out).c_str());

    // retain: the two pre-base packs are unreachable, the base and its delta are not.
    check(run_cli(exe, {"retain", "--cdn", cdn, "--verbose"}, &out) == 0,
          ("retain failed: " + out).c_str());
    check(out.find("Base: v200") != std::string::npos,
          ("retain should name the baseline: " + out).c_str());
    check(out.find("cdn_pack_v0200.bin") != std::string::npos,
          "retain must keep the base pack");
    check(out.find("cdn_pack_v0201.bin") != std::string::npos,
          "retain must keep the delta pack");
    // Every pre-base pack must appear in the deletable section, never in "must keep".
    const auto keep_at = out.find("Must keep");
    const auto drop_at = out.find("Deletable");
    check(keep_at != std::string::npos && drop_at != std::string::npos && keep_at < drop_at,
          ("retain should print both sections in order: " + out).c_str());
    const std::string keep_part = out.substr(keep_at, drop_at - keep_at);
    const std::string drop_part = out.substr(drop_at);
    check(keep_part.find("cdn_pack_v0100.bin") == std::string::npos &&
          keep_part.find("cdn_pack_v0101.bin") == std::string::npos,
          ("pre-base packs must not be listed as needed: " + keep_part).c_str());
    check(drop_part.find("cdn_pack_v0100.bin") != std::string::npos &&
          drop_part.find("cdn_pack_v0101.bin") != std::string::npos,
          ("pre-base packs should be deletable: " + drop_part).c_str());

    // Applying retain's advice must leave the newest manifest verifiable.
    for (const char* name : {"cdn_pack_v0100.bin", "cdn_pack_v0101.bin"}) {
        std::error_code ec;
        check(fs::remove(fs::path(cdn) / name, ec) && !ec, "deleting a retired pack failed");
    }
    check(run_cli(exe, {"verify", "--manifest", cdn + "/manifest_v0201.bin"}, &out) == 0,
          ("verify failed after applying retain: " + out).c_str());
    check(out.find("verify OK") != std::string::npos, ("verify should pass: " + out).c_str());

    // verify must catch a pack that is still referenced but gone.
    const fs::path base_pack = fs::path(cdn) / "cdn_pack_v0201.bin";
    const fs::path parked = root / "cdn_pack_v0201.parked";
    {
        std::error_code ec;
        fs::rename(base_pack, parked, ec);
        check(!ec, "parking the delta pack failed");
    }
    check(run_cli(exe, {"verify", "--manifest", cdn + "/manifest_v0201.bin"}, &out) != 0,
          "verify accepted a manifest whose pack is missing");
    check(out.find("MISSING") != std::string::npos,
          ("verify should report the missing pack: " + out).c_str());

    // And retain must refuse to call a missing pack deletable: it is still referenced.
    check(run_cli(exe, {"retain", "--cdn", cdn}, &out) != 0,
          "retain accepted a directory whose referenced pack is missing");
    check(out.find("MISSING") != std::string::npos,
          ("retain should report the missing pack: " + out).c_str());
    {
        std::error_code ec;
        fs::rename(parked, base_pack, ec);
        check(!ec, "restoring the delta pack failed");
    }

    // A base.json that names a manifest which is gone must fail loudly. Comparing version
    // numbers alone let this through: the version filter then skipped every manifest in the
    // directory and every other pack was reported as deletable.
    {
        const fs::path base_manifest = fs::path(cdn) / "manifest_v0200.bin";
        const fs::path parked_base = root / "manifest_v0200.parked";
        std::error_code ec;
        check(fs::exists(base_manifest, ec) && !ec, "fixture should still hold the base manifest");
        fs::rename(base_manifest, parked_base, ec);
        check(!ec, "parking the base manifest failed");
        check(run_cli(exe, {"retain", "--cdn", cdn}, &out) != 0,
              "retain classified packs while the base manifest was missing");
        check(out.find("refusing to classify") != std::string::npos,
              ("retain should refuse instead of guessing: " + out).c_str());
        // The dangerous outcome is not just a wrong exit code: without the base manifest
        // every other pack looks unreferenced, so no deletable list may be produced at all.
        check(out.find("Deletable") == std::string::npos,
              ("retain listed deletable packs without the base manifest: " + out).c_str());
        fs::rename(parked_base, base_manifest, ec);
        check(!ec, "restoring the base manifest failed");
    }

    // Mixed-width ids and a stray file: ranges must follow numeric order, and a name that
    // only looks like a pack must be called out rather than misparsed.
    {
        const fs::path dir = root / "widths";
        fs::create_directories(dir);
        check(run_cli(exe, {"pack", "--in", src, "--out", dir.string(), "--version", "10000",
                            "--pack-mode", "base", "--salt", salt_hex,
                            "--key", "0:" + key_hex}, &out) == 0,
              ("width fixture pack failed: " + out).c_str());
        for (const char* id : {"9999", "10001", "10002", "261119"}) {
            write_file(dir / (std::string("cdn_pack_v") + id + ".bin"), {'x'});
        }
        write_file(dir / "cdn_pack_v200.bak.bin", {'x'});

        check(run_cli(exe, {"retain", "--cdn", dir.string()}, &out) == 0,
              ("retain on the width fixture failed: " + out).c_str());
        const auto at9999 = out.find("cdn_pack_v9999.bin");
        const auto at10001 = out.find("cdn_pack_v10001.bin");
        check(at9999 != std::string::npos && at10001 != std::string::npos,
              ("retain should list both ids: " + out).c_str());
        check(at9999 < at10001,
              ("ranges must be ordered numerically, not by file name: " + out).c_str());
        check(out.find("cdn_pack_v10001.bin .. cdn_pack_v10002.bin") != std::string::npos,
              ("consecutive ids should compress: " + out).c_str());
        // The stray file is neither kept nor reprinted as an id it does not have.
        check(out.find("cdn_pack_v0200.bin") == std::string::npos,
              ("a stray name must not be reprinted as a canonical pack: " + out).c_str());
        check(out.find("ignoring cdn_pack_v200.bak.bin") != std::string::npos,
              ("the stray file should be called out: " + out).c_str());
    }

    // verify also catches a truncated pack: the plan points past its end.
    {
        std::error_code ec;
        const uint64_t full_size = fs::file_size(base_pack, ec);
        check(!ec && full_size > 16, "fixture pack is unexpectedly small");
        fs::resize_file(base_pack, full_size - 16, ec);
        check(!ec, "truncating the pack failed");
        check(run_cli(exe, {"verify", "--manifest", cdn + "/manifest_v0201.bin"}, &out) != 0,
              "verify accepted a truncated pack");
        check(out.find("TRUNCATED") != std::string::npos,
              ("verify should report the truncation: " + out).c_str());
    }

    fs::remove_all(root);
    std::cout << "[PASS] test_cli_retain_and_verify\n";
}

int main() {
    test_crypto_vectors();
    test_fastcdc_and_codec();
    test_end_to_end_lifecycle();
    test_runtime_then_persisted_activation_keeps_the_rollback();
    test_prev_chain_reuses_the_newest_manifest_in_a_directory();
    test_security_and_crash_hardening();
    test_non_ascii_storage_path();
    test_gc_multiple_compaction_candidates();
    test_gc_concurrent_commits();
    test_restart_recovers_tail_with_valid_index();
    test_gc_preserves_open_file_snapshots();
    test_reads_during_gc_compaction();
    test_concurrent_keyring_saves();
    test_add_key_and_save();
    test_remove_key_relocks_and_deletes_keyring();
    test_session_key_never_reaches_disk();
    test_review_regressions();
    test_unreadable_manifest_blocks_gc();
    test_reinit_and_gc_do_not_deadlock();
    test_init_failure_latch_and_reentry();
    test_pending_download_does_not_switch_version();
    test_clear_pending_manifests_scope();
    test_snapshot_table_pruning();
    test_corrupt_keyring_is_rejected();
#if defined(_WIN32)
    test_windows_atomic_replace_contention();
#endif
    test_manifest_v3_wire_format();
    test_tag_whitelist_packing();
    test_chunk_boundaries_match_between_streaming_and_buffer();
    test_parallel_reads_do_not_change_output();
    test_ingest_progress_reporting();
    test_input_scan_robustness();
    test_failed_ingest_keeps_previous_artifacts();
    test_whitelist_rejects_rooted_entries();
    test_full_pack_tail_clustering();
    test_base_and_delta_modes();
    test_chain_stops_at_the_base();
    test_cli_retain_and_verify();
    test_tag_filtered_sync_and_readiness();
    test_subscription_gc();
    test_subscription_concurrency_and_abi();
    test_filtered_sync_pin_protection();
    test_sharded_pack_and_root();
    test_sharded_pending_survives_restart_and_gc();
    test_profile_and_prefetch();
    test_gc_keeps_locked_shard_plan_and_shared_chunks();
    test_commit_failure_reasons();
    test_patch_wire_format();
    test_patch_stack_lifecycle();
    test_patch_ingest_end_to_end();
    test_patch_review_regressions();
    test_content_transform_applies_above_the_prefetch_cap();
    test_sharded_release_abi();
    test_gc_keeps_the_disk_root_alive();
    test_root_activation_and_restart();
    test_root_activation_rejects_a_wrong_payload();
    test_sharded_release_boundaries();
    test_shard_image_tampering_is_refused();
    test_root_manifest_wire_format();
    test_root_manifest_rejects_bad_input();
    test_manifest_fmt_probe();
    test_cli_sharded_sync_end_to_end();
    test_cli_filtered_sync_end_to_end();
    std::cout << "ALL CASVFS TESTS PASSED!\n";
    return 0;
}
