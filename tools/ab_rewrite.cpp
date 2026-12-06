// Reusable in-memory UnityFS rewrite. See ab_rewrite.hpp for the contract.
//
// Kept deliberately thin: all format knowledge lives in ab_bundle.cpp, so `pack --ab-rewrite` and
// the packer's pre-read threads share one parser and one decode path.
#include "ab_rewrite.hpp"

#include "ab_bundle.hpp"

#include <utility>

AbRewriteResult ab_rewrite_memory(const uint8_t* in, size_t len, const AbRewriteOptions& opt,
                                  std::vector<uint8_t>& out, std::string& err) {
    err.clear();

    // Cheapest possible rejection, before any allocation: most files in a resource tree are not
    // bundles at all (.mp3, .zip, .json, .enc), and the caller calls this for every file.
    if (!abx::LooksLikeUnityFS(in, len)) return AbRewriteResult::NotABundle;

    if (opt.max_input_bytes != 0 && static_cast<uint64_t>(len) > opt.max_input_bytes) {
        return AbRewriteResult::TooLarge;
    }

    abx::Bundle b;
    bool unsupported = false;
    if (!abx::Parse(in, len, b, err, &unsupported)) {
        if (unsupported) return AbRewriteResult::Unsupported;
        // A file that carries the signature but does not parse is corrupt, not "not a bundle":
        // silently passing it through is what turns a bad input into a bad shipped pack.
        return AbRewriteResult::Corrupt;
    }

    // Idempotence: the decision is made on the block table only. `raw_blocks_info` says nothing
    // about the data blocks, so a bundle rewritten with either flag setting comes back here as
    // AlreadyPlain - a file can never oscillate between the two on re-packing.
    if (!b.AnyCompressedBlock()) {
        err.clear();
        return AbRewriteResult::AlreadyPlain;
    }

    std::vector<uint8_t> result;
    if (!abx::SerializeUncompressed(in, len, b, opt.raw_blocks_info, result, err)) {
        if (err.rfind("unsupported", 0) == 0) return AbRewriteResult::Unsupported;
        return AbRewriteResult::Corrupt;
    }

    out = std::move(result);
    err.clear();
    return AbRewriteResult::Rewritten;
}