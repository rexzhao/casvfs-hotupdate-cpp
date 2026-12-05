#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace casvfs {

// Local, rebuildable view of what the client asked to keep on disk.
//
// This is the single source of truth for "which optional content does this install
// own": activation preflight, download planning and GC all read it instead of
// carrying their own copy. It is deliberately separate from the keyring - a
// subscription says what the player wants, a key says what they are allowed to see.
struct SubscriptionState {
    // Tags whose files must be present locally. Never empty after load: an install
    // with no subscription file is treated as {kDefaultTag}.
    std::vector<std::string> tags;
    // Individual files protected regardless of their tag (a pinned file survives
    // unsubscribe_tag() until it is unpinned).
    std::vector<std::string> pinned_files;
};

// Adds kDefaultTag when tags is empty. Every mutator funnels through this so a state
// that protects nothing can never reach the disk.
void normalize_subscriptions(SubscriptionState& state);

bool subscription_has_tag(const SubscriptionState& state, const std::string& tag);
bool subscription_has_pin(const SubscriptionState& state, const std::string& path);

// Insert in sorted order; returns false when the value was already present.
bool subscription_add(std::vector<std::string>& list, std::string value);
bool subscription_remove(std::vector<std::string>& list, const std::string& value);

// Wire format: magic "CSUB" + fmt_ver(2) + tags[] + pinned_files[]
// (fmt 2 dropped the prefetch-shard list with the shard layer; a fmt-1 record is
// refused rather than misread, and the file is a disposable cache of the
// subscription a host already knows).
// + CRC32 over everything before it. A trailing checksum is what lets init() tell
// "no subscriptions yet" (absent file) apart from "corrupted" (refuse to start).
std::vector<uint8_t> serialize_subscriptions(const SubscriptionState& state);
bool deserialize_subscriptions(const uint8_t* data, size_t len, SubscriptionState& out);

} // namespace casvfs
