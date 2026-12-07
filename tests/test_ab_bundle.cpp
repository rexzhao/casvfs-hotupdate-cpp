// Tests for the UnityFS reader/writer in tools/ab_bundle.cpp.
//
// This code parses bytes an attacker could supply (an asset bundle downloaded as part of a
// release), so most of what is checked here is refusal: the flags the writer must clear, the
// block-size branches that used to memcpy past the buffer or skip a decompression, and the
// length fields that used to size an allocation.
//
// The fixtures are built by hand rather than by a packer: the point is to produce images the
// writer would never emit, which is the only way to reach the reader's checks.
#include "ab_bundle.hpp"
#include "ab_rewrite.hpp"
#include "test_temp_dir.hpp"

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

int failures = 0;

void check(bool cond, const char* what) {
    if (!cond) {
        std::cerr << "[FAIL] " << what << "\n";
        ++failures;
    }
}

// Big-endian writers, matching what the format uses.
void Be32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(static_cast<uint8_t>(x >> 24));
    v.push_back(static_cast<uint8_t>(x >> 16));
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}
void Be64(std::vector<uint8_t>& v, uint64_t x) {
    Be32(v, static_cast<uint32_t>(x >> 32));
    Be32(v, static_cast<uint32_t>(x));
}
void CStr(std::vector<uint8_t>& v, const char* s) {
    v.insert(v.end(), s, s + std::strlen(s) + 1);
}

constexpr uint32_t kFlagInfoAtEnd = 1u << 7; // abx::kArchiveBlocksInfoAtTheEnd
constexpr uint32_t kFlagDirectory  = 1u << 6; // blocksInfo carries a node array

// A minimal but structurally valid bundle: one stored block of `payload`, plus a directory of
// one node. `info_at_end` controls where the blocksInfo sits relative to the data.
std::vector<uint8_t> MakeBundle(const std::vector<uint8_t>& payload, bool info_at_end,
                                uint32_t flags_extra = 0) {
    // blocksInfo: uncompressedBlocksInfoSize(4) + compressedBlocksInfoSize(4) + flags(2)
    //             + blockCount(4) + one block(10) + nodeCount(4) + one node(20)
    std::vector<uint8_t> info;
    // blocksInfo layout: 16-byte uncompressedDataHash, block count (u32), then 10 bytes per block
    // (uncompressedSize u32, compressedSize u32, flags u16), then the node array.
    for (int i = 0; i < 16; ++i) info.push_back(0);
    Be32(info, 1);                           // block count
    Be32(info, static_cast<uint32_t>(payload.size())); // block uncompressedSize
    Be32(info, static_cast<uint32_t>(payload.size())); // block compressedSize
    info.push_back(0);
    info.push_back(0);                       // block flags: 0 = stored, 0 = no streamed info
    Be32(info, 1);                           // node count
    Be64(info, 0);                           // node offset
    Be64(info, payload.size());              // node size
    Be32(info, 4);                           // node flags: serialized file
    info.push_back(0);                       // node path: empty, NUL-terminated

    std::vector<uint8_t> header;
    CStr(header, "UnityFS");
    Be32(header, 7);                         // version: >= 7 means the header is aligned to 16
    CStr(header, "5.x.x");
    CStr(header, "2019.4.25f1");
    // total size, filled in below
    const size_t size_field = header.size();
    Be64(header, 0);
    Be32(header, static_cast<uint32_t>(info.size())); // compressedBlocksInfoSize
    Be32(header, static_cast<uint32_t>(info.size())); // uncompressedBlocksInfoSize
    uint32_t flags = static_cast<uint32_t>(abx::kArchiveBlocksAndDirectoryInfoCombined);
    if (info_at_end) flags |= kFlagInfoAtEnd;
    flags |= flags_extra;
    Be32(header, flags);

    std::vector<uint8_t> out = header;
    while (out.size() % 16 != 0) out.push_back(0); // headerSize is 16-aligned for version >= 7

    if (!info_at_end) out.insert(out.end(), info.begin(), info.end());
    out.insert(out.end(), payload.begin(), payload.end());
    if (info_at_end) out.insert(out.end(), info.begin(), info.end());

    // total size is the whole file
    const uint64_t total = out.size();
    for (int i = 0; i < 8; ++i) {
        out[size_field + i] =
            static_cast<uint8_t>(total >> (56 - 8 * i));
    }
    return out;
}

void WriteBe32At(std::vector<uint8_t>& v, size_t at, uint32_t x) {
    v[at] = static_cast<uint8_t>(x >> 24);
    v[at + 1] = static_cast<uint8_t>(x >> 16);
    v[at + 2] = static_cast<uint8_t>(x >> 8);
    v[at + 3] = static_cast<uint8_t>(x);
}

// 1. The rewrite must produce a bundle the reader can parse, for both blocksInfo layouts.
//    The old writer cleared only the compression bits, so a BlocksInfoAtTheEnd input came back
//    with the flag still set and the blocksInfo at the front - unreadable.
void test_rewrite_round_trip_for_both_layouts() {
    const std::vector<uint8_t> payload{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

    for (bool info_at_end : {false, true}) {
        const auto in = MakeBundle(payload, info_at_end);
        abx::Bundle parsed{};
        std::string err;
        check(abx::Parse(in.data(), in.size(), parsed, err), "the fixture must parse");
        check(parsed.blocks.size() == 1, "the fixture must have one block");

        std::vector<uint8_t> out;
        check(abx::SerializeUncompressed(in.data(), in.size(), parsed, true, out, err),
              ("SerializeUncompressed failed: " + err).c_str());

        abx::Bundle rewritten{};
        check(abx::Parse(out.data(), out.size(), rewritten, err),
              ("the rewritten bundle must parse: " + err).c_str());
        check(!rewritten.HasInfoAtEnd(),
              "the rewrite must clear BlocksInfoAtTheEnd (it writes the info first)");
        check(rewritten.PlainDataSize() == payload.size(),
              "the rewritten bundle must describe the same payload size");

        std::vector<uint8_t> decoded;
        check(abx::DecodePayload(out.data(), out.size(), rewritten, decoded, err),
              ("the rewritten bundle must decode: " + err).c_str());
        check(decoded == payload, "the rewritten bundle must carry the same bytes");
    }
}

// 2. A stored block whose sizes disagree must be refused, not memcpy'd at the larger size.
void test_stored_block_with_mismatched_sizes_is_refused() {
    const std::vector<uint8_t> payload(64, 0x5A);
    auto in = MakeBundle(payload, false);

    abx::Bundle b{};
    std::string err;
    check(abx::Parse(in.data(), in.size(), b, err), "the fixture must parse");

    // The reader's data section starts after the header + blocksInfo. Claim the stored block is
    // bigger than its output: the old code took the "compressed == uncompressed" shortcut or
    // memcpy'd compressedSize bytes into an uncompressedSize-sized destination.
    std::vector<uint8_t> decoded;
    b.blocks[0].compressedSize   = static_cast<uint32_t>(payload.size() + 8);
    b.blocks[0].uncompressedSize = static_cast<uint32_t>(payload.size());
    check(!abx::DecodePayload(in.data(), in.size(), b, decoded, err),
          "a stored block whose sizes disagree must be refused");
    check(decoded.empty(), "a refused decode must not leave a partial buffer");
}

// 3. A missing block codec must be refused rather than handed to the wrong decoder.
void test_unsupported_block_codec_is_refused() {
    const std::vector<uint8_t> payload(32, 0x11);
    auto in = MakeBundle(payload, false);
    abx::Bundle b{};
    std::string err;
    check(abx::Parse(in.data(), in.size(), b, err), "the fixture must parse");

    b.blocks[0].flags = 7; // an unknown compression type
    std::vector<uint8_t> decoded;
    check(!abx::DecodePayload(in.data(), in.size(), b, decoded, err),
          "an unknown block compression type must be refused");
}

// 4. A blocksInfo that claims more plaintext than any real bundle is refused before the
//    allocation happens.
void test_implausible_blocks_info_size_is_refused() {
    const std::vector<uint8_t> payload(16, 0);
    auto in = MakeBundle(payload, false);
    // uncompressedBlocksInfoSize sits right after compressedBlocksInfoSize.
    const size_t size_field = 8 + 4 + 6 + 6 + 8; // "UnityFS" + version + web + revision + total
    WriteBe32At(in, size_field + 4, 0xFFFFFFFFu);
    abx::Bundle b{};
    std::string err;
    check(!abx::Parse(in.data(), in.size(), b, err),
          "a 4 GiB uncompressedBlocksInfoSize must be refused");
}

// 5. A node count larger than the payload can hold is refused before reserve().
void test_implausible_node_count_is_refused() {
    const std::vector<uint8_t> payload(16, 0);
    auto in = MakeBundle(payload, false);
    abx::Bundle b{};
    std::string err;
    check(abx::Parse(in.data(), in.size(), b, err), "the fixture must parse");

    // Rebuild the image with a node count that cannot be satisfied by the bytes present.
    auto broken = in;
    // The info region starts at headerSize; find it by parsing offsets is fragile, so locate the
    // node count by scanning for the known single-node pattern instead.
    const std::vector<uint8_t> node_pattern = {0, 0, 0, 1,            // node count
                                               0, 0, 0, 0, 0, 0, 0, 0, // offset
                                               0, 0, 0, 0, 0, 0, 0, 16}; // size
    bool patched = false;
    for (size_t i = 0; i + node_pattern.size() <= broken.size(); ++i) {
        if (std::memcmp(broken.data() + i, node_pattern.data(), node_pattern.size()) == 0) {
            // 0xFFFFFFFF, not a merely large value: with the bound computed from info.size()
            // (empty for an uncompressed blocksInfo) the check underflowed and never fired, so
            // only an allocation-sized count proves it works.
            WriteBe32At(broken, i, 0xFFFFFFFFu);
            patched = true;
            break;
        }
    }
    check(patched, "the fixture must contain the node array");
    abx::Bundle b2{};
    std::string err2;
    check(!abx::Parse(broken.data(), broken.size(), b2, err2),
          "a node count larger than the payload must be refused");
    check(err2.find("node count") != std::string::npos,
          ("the refusal must come from the node-count bound, not from a later read: " + err2).c_str());
}

} // namespace

int main() {
    test_rewrite_round_trip_for_both_layouts();
    test_stored_block_with_mismatched_sizes_is_refused();
    test_unsupported_block_codec_is_refused();
    test_implausible_blocks_info_size_is_refused();
    test_implausible_node_count_is_refused();

    if (failures != 0) {
        std::cerr << failures << " ab_bundle test(s) FAILED\n";
        return 1;
    }
    std::cout << "[PASS] ab_bundle flags, block sizes and length bounds\n";
    return 0;
}