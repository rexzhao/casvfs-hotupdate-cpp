#!/usr/bin/env bash
set -euo pipefail
# Build Android shared libraries (libcasvfs.so) for each requested ABI.
#
# Usage: ANDROID_NDK_HOME=/path/to/ndk ./scripts/build_android.sh [build_all.py options...]
#
# Everything is forwarded to build_all.py --target android, so --ndk, --abis and --api-level work:
#
#   ./scripts/build_android.sh --abis arm64-v8a --api-level 21
#
# There used to be a "use_zstd" positional argument here. zstd is bundled now, so it did nothing but
# silently swallow the argument; and because the script handled only that one flag, --abis and
# --api-level were dropped on the floor when passed through it.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${SCRIPT_DIR}/build_all.py" --target android "$@"
