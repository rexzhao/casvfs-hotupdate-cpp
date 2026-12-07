#pragma once

#include "casvfs/types.hpp"
#include <string>
#include <unordered_map>
#include <vector>

namespace casvfs {

// Client keyring mapping key_id -> 32-byte envelope key.
//
// Memory only. Holding keys on disk is the host's decision, not the VFS's: a host that wants them
// back after a restart writes them wherever it already stores secrets, and one that must not
// (an event key) simply keeps the engine alive.
class Keyring {
public:
    Keyring() = default;
    // Wipes every remaining key on the way out. An engine holds the release key for its whole
    // life, so destroying it is the last moment the caller has to have those bytes forgotten -
    // and a destructor that only frees the map leaves them in the freed node.
    ~Keyring();
    Keyring(const Keyring&)            = default;
    Keyring& operator=(const Keyring&) = default;

    void set_key(uint32_t key_id, const Key32& key);
    bool has_key(uint32_t key_id) const;
    bool get_key(uint32_t key_id, Key32& out) const;
    void remove_key(uint32_t key_id);
    std::vector<uint32_t> list_key_ids() const;

private:
    std::unordered_map<uint32_t, Key32> keys_;
};

// Hard bounds on an envelope's decompressed plaintext (decompression-bomb guard).
// The lower bound is the tag count (u16) plus the file count (u32) of an empty envelope,
// which must stay representable so a manifest without files is still a valid manifest.
constexpr uint32_t kMaxEnvelopePlainBytes = 256u * 1024u * 1024u;
constexpr uint32_t kMinEnvelopePlainBytes = 6u;

// Serialize FileEntries against the manifest's download_plan. Only references whose
// chunk_id appears in `download_plan` can be serialized; the plan index replaces the
// 32-byte chunk_id, and raw_offset/comp_len are dropped (both are recoverable).
// The per-file tags are written as one shared, sorted tag table at the head of the
// payload and referenced by index, so a repeated tag costs 2 bytes, not its length.
// Returns false when a chunk_id is missing from the plan.
bool serialize_file_entries(const std::vector<FileEntry>& entries,
                            const std::vector<DownloadPlanEntry>& download_plan,
                            std::vector<uint8_t>& out);

// Rebuilds the in-memory FileEntries from a plaintext payload: chunk_id and
// comp_len come from download_plan[plan_index], raw_offset accumulates raw_len and
// must end at the file's raw_size, and tag indices are mapped back to their strings.
// Rejects an out-of-range plan_index or tag index, a chunk count that cannot fit the
// remaining bytes, and a raw_size mismatch.
bool deserialize_file_entries(const uint8_t* data, size_t len,
                              const std::vector<DownloadPlanEntry>& download_plan,
                              std::vector<FileEntry>& out);

// Seal (encrypt) an envelope: serialize FileEntries against `download_plan`, compress inside the
// AEAD boundary and record the codec in plain_flags. The plan is copied into the returned envelope
// and its (chunk_id, comp_len) rows become part of the AAD, so from here on the location table is
// as tamper-evident as the entries. Local compression keeps the output deterministic.
ManifestEnvelope seal_envelope(uint32_t key_id,
                               const std::string& aad,
                               const Key32& key,
                               const std::vector<FileEntry>& entries,
                               const std::vector<DownloadPlanEntry>& download_plan,
                               int compression_level = 3);

// Open an envelope: verify env.aad == expected_aad, prove the plan matches the AAD, bound
// plain_raw_len, decrypt, decompress and rehydrate against env.download_plan. Self-contained by
// design - passing a plan from elsewhere would let a caller resolve chunk ids the envelope never
// named. A locked, foreign, spliced or tampered envelope is reported as false, never as partial
// data.
bool open_envelope(const ManifestEnvelope& env,
                   const Key32& key,
                   const std::string& expected_aad,
                   std::vector<FileEntry>& out_entries);

// Serialize / deserialize a full Manifest image. The reader accepts exactly kManifestFmtVer and
// reports anything else as unreadable; use peek_manifest_fmt_ver() to tell "another version" apart
// from "corrupt" before blaming the file.
std::vector<uint8_t> serialize_manifest(const Manifest& manifest);
bool deserialize_manifest(const uint8_t* data, size_t len, Manifest& out);

// Reads just the format version out of a manifest image. Use it to tell "this file is a
// manifest from an older/other format version" apart from "this file is corrupt or
// not a manifest at all": deserialize_manifest() only reports a plain bool, so callers
// that want to explain a refusal need this cheap probe. Returns false when the image
// is too short or does not start with the CMNF magic (so out_fmt_ver is meaningless).
bool peek_manifest_fmt_ver(const uint8_t* data, size_t len, uint32_t& out_fmt_ver);

bool save_manifest_file(const std::string& path, const Manifest& manifest);
bool load_manifest_file(const std::string& path, Manifest& out);

} // namespace casvfs
