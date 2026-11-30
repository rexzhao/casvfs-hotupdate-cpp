#pragma once

#include "casvfs/types.hpp"
#include <string>
#include <unordered_map>
#include <vector>

namespace casvfs {

// Client keyring mapping key_id -> 32-byte envelope key
class Keyring {
public:
    void set_key(uint32_t key_id, const Key32& key);
    bool has_key(uint32_t key_id) const;
    bool get_key(uint32_t key_id, Key32& out) const;
    void remove_key(uint32_t key_id);
    std::vector<uint32_t> list_key_ids() const;

    std::vector<uint8_t> serialize() const;
    bool deserialize(const uint8_t* data, size_t len);

private:
    std::unordered_map<uint32_t, Key32> keys_;
};

// Serialize / deserialize FileEntry lists
std::vector<uint8_t> serialize_file_entries(const std::vector<FileEntry>& entries);
bool deserialize_file_entries(const uint8_t* data, size_t len, std::vector<FileEntry>& out);

// Seal (encrypt) and open (decrypt) a ManifestEnvelope using ChaCha20-Poly1305 with AAD
ManifestEnvelope seal_envelope(uint32_t key_id,
                               const std::string& aad,
                               const Key32& key,
                               const std::vector<FileEntry>& entries);

bool open_envelope(const ManifestEnvelope& env,
                   const Key32& key,
                   std::vector<FileEntry>& out_entries);

// Serialize / deserialize full Manifest binary representation
std::vector<uint8_t> serialize_manifest(const Manifest& manifest);
bool deserialize_manifest(const uint8_t* data, size_t len, Manifest& out);

bool save_manifest_file(const std::string& path, const Manifest& manifest);
bool load_manifest_file(const std::string& path, Manifest& out);

} // namespace casvfs
