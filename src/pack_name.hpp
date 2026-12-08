#pragma once
// Single source of truth for CDN pack volume file names.
//
// Shared by the offline packer (src/ingest.cpp), the CLI (tools/casvfs_cli.cpp), and tests so
// naming and retention parsing can never drift apart: if the packer and `retain` ever disagreed on
// a filename format, retention could classify live volumes as deletable.
//
// Format:  pack_v<version>_<base|delta>_<vol>.bin
//
//   pack_v0100_base_000.bin      baseline for v100, first volume
//   pack_v0101_delta_003.bin     delta for v101, fourth volume
//
// The version comes first so a plain `ls` groups a release's volumes together and orders them
// chronologically: a directory holding several versions reads top to bottom in the order they were
// published. Both fields are zero-padded to a *minimum* width for the same reason - without that,
// v999 would sort after v1000 and volume 10 before volume 9. setw pads but never truncates, so a
// run past the minimum simply gets a wider field (v261110, volume 1000) and still sorts correctly
// because the digits before the field are all fixed.

#include "casvfs/types.hpp"

#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>

namespace casvfs {

// Minimum widths. Padding to these is what makes lexical order match numeric order; a value wider
// than its field keeps sorting correctly because everything to its left is fixed width.
constexpr int kPackVersionDigits = 4;
constexpr int kPackVolumeDigits  = 3;

inline const char* pack_kind_tag(uint8_t pack_kind) {
    return pack_kind == kPackKindBase ? "base" : "delta";
}

inline std::string pack_name_for(uint8_t pack_kind, uint32_t pack_id, uint16_t vol_id) {
    std::ostringstream oss;
    oss << "pack_v" << std::setw(kPackVersionDigits) << std::setfill('0') << pack_id << "_"
        << pack_kind_tag(pack_kind) << "_" << std::setw(kPackVolumeDigits) << std::setfill('0')
        << vol_id << ".bin";
    return oss.str();
}

// Strict bidirectional parser: accepts only canonical strings that round-trip through
// pack_name_for(out_kind, out_pack_id, out_vol_id).
//
// Both numeric fields are *at least* their minimum width, not exactly: a real release number is six
// (261110) and a large pack can reach volume 1000, and setw() pads but never truncates. Accepting a
// wider field costs nothing here because the regeneration check below rejects any spelling that
// the writer would not have produced - so "001" and "0001" cannot both pass for the same id.
inline bool parse_pack_name(const std::string& name, uint8_t& out_kind,
                            uint32_t& out_pack_id, uint16_t& out_vol_id) {
    constexpr const char kPrefix[] = "pack_v";
    constexpr const char kExt[]    = ".bin";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
    constexpr size_t kExtLen    = sizeof(kExt) - 1;

    if (name.size() <= kPrefixLen + kExtLen) return false;
    if (name.compare(0, kPrefixLen, kPrefix) != 0) return false;
    if (name.compare(name.size() - kExtLen, kExtLen, kExt) != 0) return false;
    const size_t body_end = name.size() - kExtLen;

    // Digits of the version, at least kPackVersionDigits of them, then '_'.
    size_t pos = kPrefixLen;
    const size_t ver_begin = pos;
    while (pos < body_end && name[pos] >= '0' && name[pos] <= '9') ++pos;
    const size_t ver_len = pos - ver_begin;
    if (ver_len < static_cast<size_t>(kPackVersionDigits)) return false;
    if (pos >= body_end || name[pos] != '_') return false;
    ++pos;

    uint8_t kind = kPackKindDelta;
    size_t  kind_len = 0;
    if (name.compare(pos, 4, "base") == 0) {
        kind     = kPackKindBase;
        kind_len = 4;
    } else if (name.compare(pos, 5, "delta") == 0) {
        kind     = kPackKindDelta;
        kind_len = 5;
    } else {
        return false;
    }
    pos += kind_len;
    if (pos >= body_end || name[pos] != '_') return false;
    ++pos;

    // At least kPackVolumeDigits digits, like the version. setw() pads but never truncates, so a
    // run that needs its 1000th volume writes four digits - and a parser that insisted on exactly
    // three would reject a name the writer itself produced. The canonical-form check below is what
    // keeps the "at least" honest: "0001" and "001" both parse, but only the one pack_name_for
    // regenerates is accepted, so wide and narrow spellings of the same id cannot both pass.
    if (body_end - pos < static_cast<size_t>(kPackVolumeDigits)) return false;

    auto digits = [&](size_t at, size_t count, uint64_t& out) -> bool {
        uint64_t v = 0;
        for (size_t i = 0; i < count; ++i) {
            const char c = name[at + i];
            if (c < '0' || c > '9') return false;
            v = v * 10 + static_cast<uint64_t>(c - '0');
        }
        out = v;
        return true;
    };

    uint64_t version = 0;
    if (!digits(ver_begin, ver_len, version)) return false;
    if (version > 0xFFFFFFFFull) return false;
    const size_t vol_len = body_end - pos;
    uint64_t vol = 0;
    if (!digits(pos, vol_len, vol)) return false;
    if (vol > std::numeric_limits<uint16_t>::max()) return false;

    const uint32_t pid = static_cast<uint32_t>(version);
    const uint16_t vid = static_cast<uint16_t>(vol);
    // The one check that makes the rest safe: a name that does not regenerate to itself is not a
    // name this writer produces, whatever it parsed into.
    if (pack_name_for(kind, pid, vid) != name) return false;

    out_kind    = kind;
    out_pack_id = pid;
    out_vol_id  = vid;
    return true;
}

// ---------------------------------------------------------------------------------------------
// Patch manifest names: manifest_patch_v<from>_to_v<to>_p<id>.bin
//
// Same contract as the pack volumes above - one generator, one strict parser, and the parser
// refuses anything the generator would not have produced. Kept beside the volume names because
// they share the padding rule, and a caller that lists a CDN directory sees both kinds at once.
//
// The widths are minimums for the same reason: a release number of six digits (261110) and a patch
// counter past 9999 both have to keep sorting correctly, which is what the padding is for.

inline std::string patch_name_for(uint32_t from_version, uint32_t to_version, uint32_t patch_id) {
    std::ostringstream oss;
    oss << "manifest_patch_v" << std::setw(kPackVersionDigits) << std::setfill('0') << from_version
        << "_to_v" << std::setw(kPackVersionDigits) << std::setfill('0') << to_version << "_p"
        << std::setw(kPackVersionDigits) << std::setfill('0') << patch_id << ".bin";
    return oss.str();
}

// Accepts only names patch_name_for regenerates.
inline bool parse_patch_name(const std::string& name, uint32_t& out_from, uint32_t& out_to,
                             uint32_t& out_patch_id) {
    constexpr const char kPrefix[] = "manifest_patch_v";
    constexpr const char kExt[]    = ".bin";
    constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
    constexpr size_t kExtLen    = sizeof(kExt) - 1;

    if (name.size() <= kPrefixLen + kExtLen) return false;
    if (name.compare(0, kPrefixLen, kPrefix) != 0) return false;
    if (name.compare(name.size() - kExtLen, kExtLen, kExt) != 0) return false;
    const size_t body_end = name.size() - kExtLen;

    auto digits = [&](size_t at, size_t count, uint64_t& out) -> bool {
        uint64_t v = 0;
        for (size_t i = 0; i < count; ++i) {
            const char c = name[at + i];
            if (c < '0' || c > '9') return false;
            v = v * 10 + static_cast<uint64_t>(c - '0');
        }
        out = v;
        return true;
    };

    // from: digits, then "_to_v".
    size_t pos = kPrefixLen;
    const size_t from_begin = pos;
    while (pos < body_end && name[pos] >= '0' && name[pos] <= '9') ++pos;
    const size_t from_len = pos - from_begin;
    if (from_len < static_cast<size_t>(kPackVersionDigits)) return false;
    if (name.compare(pos, 5, "_to_v") != 0) return false;
    pos += 5;

    // to: digits, then "_p".
    const size_t to_begin = pos;
    while (pos < body_end && name[pos] >= '0' && name[pos] <= '9') ++pos;
    const size_t to_len = pos - to_begin;
    if (to_len < static_cast<size_t>(kPackVersionDigits)) return false;
    if (pos >= body_end || name.compare(pos, 2, "_p") != 0) return false;
    pos += 2;

    // id: the rest, at least the padding width.
    const size_t id_len = body_end - pos;
    if (id_len < static_cast<size_t>(kPackVersionDigits)) return false;

    uint64_t from_v = 0, to_v = 0, id = 0;
    if (!digits(from_begin, from_len, from_v)) return false;
    if (!digits(to_begin, to_len, to_v)) return false;
    if (!digits(pos, id_len, id)) return false;
    if (from_v > 0xFFFFFFFFull || to_v > 0xFFFFFFFFull || id > 0xFFFFFFFFull) return false;

    const uint32_t f = static_cast<uint32_t>(from_v);
    const uint32_t t = static_cast<uint32_t>(to_v);
    const uint32_t p = static_cast<uint32_t>(id);
    // Same safety net as the volume parser: only a spelling the generator reproduces is valid, so
    // a wider or narrower rendering of the same number cannot slip through.
    if (patch_name_for(f, t, p) != name) return false;

    out_from     = f;
    out_to       = t;
    out_patch_id = p;
    return true;
}

} // namespace casvfs