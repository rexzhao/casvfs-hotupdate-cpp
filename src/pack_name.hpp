#pragma once
// Single source of truth for CDN pack volume file names.
//
// Shared by the offline packer (src/ingest.cpp), the CLI (tools/casvfs_cli.cpp), and tests so
// naming and retention parsing can never drift apart: if the packer and `retain` ever disagreed on
// a filename format, retention could classify live volumes as deletable.
//
// Format:
//   Base:  pack_base_v0100_000.bin   (pack_id >= 4 zero-padded digits, vol_id >= 3 zero-padded digits, no 'v' before vol_id)
//   Delta: pack_delta_v0101_000.bin

#include "casvfs/types.hpp"

#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <limits>
#include <sstream>
#include <string>

namespace casvfs {

inline std::string pack_name_for(uint8_t pack_kind, uint32_t pack_id, uint16_t vol_id) {
    std::ostringstream oss;
    oss << (pack_kind == kPackKindBase ? "pack_base_v" : "pack_delta_v")
        << std::setw(4) << std::setfill('0') << pack_id << "_"
        << std::setw(3) << std::setfill('0') << vol_id << ".bin";
    return oss.str();
}

// Strict bidirectional parser: accepts only canonical strings that round-trip through
// pack_name_for(out_kind, out_pack_id, out_vol_id).
inline bool parse_pack_name(const std::string& name, uint8_t& out_kind,
                            uint32_t& out_pack_id, uint16_t& out_vol_id) {
    constexpr const char* kBasePrefix  = "pack_base_v";
    constexpr const char* kDeltaPrefix = "pack_delta_v";
    constexpr const char* kExt         = ".bin";
    uint8_t kind = kPackKindDelta;
    size_t prefix_len = 0;
    if (name.rfind(kBasePrefix, 0) == 0) {
        kind = kPackKindBase;
        prefix_len = std::strlen(kBasePrefix);
    } else if (name.rfind(kDeltaPrefix, 0) == 0) {
        kind = kPackKindDelta;
        prefix_len = std::strlen(kDeltaPrefix);
    } else {
        return false;
    }
    const size_t ext_len = std::strlen(kExt);
    if (name.size() <= prefix_len + ext_len) return false;
    if (name.compare(name.size() - ext_len, ext_len, kExt) != 0) return false;
    const size_t body_end = name.size() - ext_len;
    const size_t sep = name.find('_', prefix_len);
    if (sep == std::string::npos || sep == prefix_len || sep + 1 >= body_end) return false;

    uint64_t parsed_id = 0;
    for (size_t i = prefix_len; i < sep; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
        parsed_id = parsed_id * 10 + static_cast<uint64_t>(name[i] - '0');
        if (parsed_id > std::numeric_limits<uint32_t>::max()) return false;
    }
    uint64_t parsed_vol = 0;
    for (size_t i = sep + 1; i < body_end; ++i) {
        if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
        parsed_vol = parsed_vol * 10 + static_cast<uint64_t>(name[i] - '0');
        if (parsed_vol > std::numeric_limits<uint16_t>::max()) return false;
    }
    const uint32_t pid = static_cast<uint32_t>(parsed_id);
    const uint16_t vid = static_cast<uint16_t>(parsed_vol);
    if (pack_name_for(kind, pid, vid) != name) return false;
    out_kind    = kind;
    out_pack_id = pid;
    out_vol_id  = vid;
    return true;
}

} // namespace casvfs
