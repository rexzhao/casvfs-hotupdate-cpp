#!/usr/bin/env bash
set -euo pipefail
# Build Android shared libraries (libcasvfs.so) for arm64-v8a, armeabi-v7a, x86_64
# Usage: ANDROID_NDK_HOME=/path/to/ndk ./scripts/build_android.sh [use_zstd]
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXTRA=()
if [[ "${1:-}" == "--use-zstd" ]]; then
  EXTRA+=(--use-zstd)
fi
python3 "${SCRIPT_DIR}/build_all.py" --target android "${EXTRA[@]}"
