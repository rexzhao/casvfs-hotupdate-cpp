#pragma once
// Progress rendering for `pack`.
//
// The library only reports snapshots (IngestOptions::on_progress); terminal policy lives
// here so the core stays free of it and both tools render identically.
//
// On a TTY the line is redrawn in place with '\r'. When stderr is redirected (CI logs,
// `> log 2>&1`) redrawing is pointless and would fill the file with control characters,
// so it prints a plain line only every few percent instead.
#include "casvfs/ingest.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

namespace cli_progress {

// TTY detection decides between redrawing one line and appending a line per 10%.
// CASVFS_PROGRESS=always|never overrides it: a native Windows binary behind an MSYS pty
// sees a pipe and cannot detect a terminal, and CI may want one mode or the other
// regardless of how it was launched.
inline bool stderr_is_tty() {
    const char* forced = std::getenv("CASVFS_PROGRESS");
    if (forced != nullptr) {
        if (std::strcmp(forced, "always") == 0) return true;
        if (std::strcmp(forced, "never") == 0) return false;
    }
#if defined(_WIN32)
    return _isatty(_fileno(stderr)) != 0;
#else
    return isatty(fileno(stderr)) != 0;
#endif
}

inline std::string human_bytes(uint64_t bytes) {
    static const char* kUnits[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    size_t unit = 0;
    while (value >= 1024.0 && unit + 1 < sizeof(kUnits) / sizeof(kUnits[0])) {
        value /= 1024.0;
        ++unit;
    }
    char buf[64];
    if (unit == 0) {
        std::snprintf(buf, sizeof(buf), "%llu %s", static_cast<unsigned long long>(bytes),
                      kUnits[unit]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", value, kUnits[unit]);
    }
    return std::string(buf);
}

// Feeds IngestOptions::on_progress. Copying it into the options is fine: the callback is
// invoked from the same thread that called run_ingest().
class PackReporter {
public:
    PackReporter() : tty_(stderr_is_tty()) {}

    void operator()(const casvfs::IngestProgress& p) {
        if (!should_draw(p)) return;
        render(p);
    }

    // Ends the in-place line so the summary that follows starts on a clean one. Only the
    // TTY mode needs this: the redirected mode already terminates every line it writes, so
    // an extra newline here would leave a blank line in the log.
    void finish() {
        if (drew_ && tty_) {
            std::fputc('\n', stderr);
            std::fflush(stderr);
        }
        drew_ = false;
    }

private:
    bool should_draw(const casvfs::IngestProgress& p) {
        // Always draw the phase change and the last snapshot, so a short pack still shows
        // something and the final state is never dropped by the throttle.
        const bool final_snapshot = p.files_total > 0 && p.files_done >= p.files_total;
        if (p.sealing != last_sealing_) {
            last_sealing_ = p.sealing;
            return true;
        }
        if (!drew_ || final_snapshot) return true;

        const auto now = std::chrono::steady_clock::now();
        if (now - last_draw_ < std::chrono::milliseconds(100)) return false;
        if (!tty_) {
            // Non-TTY: one line per 10% so a redirected log stays readable.
            const int pct = percent(p);
            if (pct < last_percent_ + 10 && pct != 100) return false;
        }
        return true;
    }

    static int percent(const casvfs::IngestProgress& p) {
        if (p.bytes_total > 0) {
            return static_cast<int>(p.bytes_done * 100 / p.bytes_total);
        }
        if (p.files_total > 0) {
            return static_cast<int>(p.files_done * 100 / p.files_total);
        }
        return 100;
    }

    void render(const casvfs::IngestProgress& p) {
        std::string line;
        char head[128];
        if (p.sealing) {
            std::snprintf(head, sizeof(head), "  Sealing envelopes ");
            line = head;
            // bytes_total is 0 when the caller did not supply sizes (the packer no longer
            // stats every input just to print a denominator); say "N files" then instead of
            // "0 B in N files".
            if (p.bytes_total > 0) {
                line += human_bytes(p.bytes_total);
                line += " in ";
            }
            line += std::to_string(p.files_done);
            line += " files...";
        } else {
            const int pct = percent(p);
            if (p.bytes_total > 0) {
                std::snprintf(head, sizeof(head), "  Chunking %5d%%  %llu/%llu files  %s / %s",
                              pct,
                              static_cast<unsigned long long>(p.files_done),
                              static_cast<unsigned long long>(p.files_total),
                              human_bytes(p.bytes_done).c_str(),
                              human_bytes(p.bytes_total).c_str());
            } else {
                std::snprintf(head, sizeof(head), "  Chunking %5d%%  %llu/%llu files  %s",
                              pct,
                              static_cast<unsigned long long>(p.files_done),
                              static_cast<unsigned long long>(p.files_total),
                              human_bytes(p.bytes_done).c_str());
            }
            line = head;
            if (!p.current_file.empty()) {
                // Keep the line inside a typical terminal: the tail of the path is the
                // informative part, so trim from the front.
                constexpr size_t kMaxPath = 48;
                const std::string& path = p.current_file;
                line += "  ";
                if (path.size() > kMaxPath) {
                    line += "...";
                    line += path.substr(path.size() - (kMaxPath - 3));
                } else {
                    line += path;
                }
            }
            last_percent_ = pct;
        }

        if (tty_) {
            std::fputc('\r', stderr);
            std::fputs(line.c_str(), stderr);
            // Overwrite anything left over from a longer previous line.
            for (size_t i = line.size(); i < last_len_; ++i) std::fputc(' ', stderr);
            last_len_ = line.size();
        } else {
            std::fputs(line.c_str(), stderr);
            std::fputc('\n', stderr);
        }
        std::fflush(stderr);
        drew_ = true;
        last_draw_ = std::chrono::steady_clock::now();
    }

    bool tty_ = false;
    bool drew_ = false;
    bool last_sealing_ = false;
    int last_percent_ = -1;
    size_t last_len_ = 0;
    std::chrono::steady_clock::time_point last_draw_{};
};

// Progress for `sync`, which walks a fixed list of ranges instead of a file set.
//
// Same terminal policy as PackReporter - redraw one line on a TTY, one line per 10% when
// redirected - but a first install is tens of gigabytes, so the rate is part of the line: "how
// long is this going to take" is the question a progress display exists to answer.
class SyncReporter {
public:
    SyncReporter(size_t total_ranges, uint64_t total_bytes)
        : tty_(stderr_is_tty()), total_ranges_(total_ranges), total_bytes_(total_bytes) {}

    void update(size_t done_ranges, uint64_t done_bytes) {
        if (!should_draw(done_ranges, done_bytes)) return;

        const int pct = total_bytes_ > 0
                            ? static_cast<int>(done_bytes * 100 / total_bytes_)
                            : (total_ranges_ > 0
                                   ? static_cast<int>(done_ranges * 100 / total_ranges_)
                                   : 100);

        std::string line = "  Syncing ";
        char head[192];
        std::snprintf(head, sizeof(head), "%5d%%  %zu/%zu ranges  %s / %s", pct, done_ranges,
                      total_ranges_, human_bytes(done_bytes).c_str(),
                      human_bytes(total_bytes_).c_str());
        line += head;

        const auto now = std::chrono::steady_clock::now();
        const double secs =
            std::chrono::duration<double>(now - started_).count();
        if (secs > 0.5 && done_bytes > 0) {
            const double rate = static_cast<double>(done_bytes) / secs;
            std::snprintf(head, sizeof(head), "  %s/s", human_bytes(
                              static_cast<uint64_t>(rate)).c_str());
            line += head;
            if (done_bytes < total_bytes_) {
                const uint64_t left = total_bytes_ - done_bytes;
                const uint64_t eta = static_cast<uint64_t>(
                    static_cast<double>(left) / (rate > 0 ? rate : 1.0));
                std::snprintf(head, sizeof(head), "  eta %llus",
                              static_cast<unsigned long long>(eta));
                line += head;
            }
        }

        draw(line);
        last_percent_ = pct;
    }

    // Terminates the in-place line so the summary starts on a clean one.
    void finish() {
        if (drew_ && tty_) {
            std::fputc('\n', stderr);
            std::fflush(stderr);
        }
        drew_ = false;
    }

private:
    bool should_draw(size_t done_ranges, uint64_t done_bytes) {
        const bool final_snapshot =
            done_ranges >= total_ranges_ || (total_bytes_ > 0 && done_bytes >= total_bytes_);
        if (!drew_ || final_snapshot) return true;

        const auto now = std::chrono::steady_clock::now();
        if (now - last_draw_ < std::chrono::milliseconds(100)) return false;
        if (!tty_) {
            const int pct = total_bytes_ > 0
                                ? static_cast<int>(done_bytes * 100 / total_bytes_)
                                : static_cast<int>(done_ranges * 100 / (total_ranges_ ? total_ranges_ : 1));
            if (pct < last_percent_ + 10 && pct != 100) return false;
        }
        return true;
    }

    void draw(const std::string& line) {
        if (tty_) {
            std::fputs("\r", stderr);
            std::fputs(line.c_str(), stderr);
            for (size_t i = line.size(); i < last_len_; ++i) std::fputc(' ', stderr);
            last_len_ = line.size();
        } else {
            std::fputs(line.c_str(), stderr);
            std::fputc('\n', stderr);
        }
        std::fflush(stderr);
        drew_ = true;
        last_draw_ = std::chrono::steady_clock::now();
    }

    bool   tty_ = false;
    bool   drew_ = false;
    size_t total_ranges_ = 0;
    uint64_t total_bytes_ = 0;
    int    last_percent_ = -1;
    size_t last_len_ = 0;
    std::chrono::steady_clock::time_point started_{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::time_point last_draw_{};
};

} // namespace cli_progress
