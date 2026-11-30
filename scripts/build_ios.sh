#!/usr/bin/env bash
set -euo pipefail
# Build iOS static library + XCFramework (device arm64 + simulator arm64/x86_64)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
python3 "${SCRIPT_DIR}/build_all.py" --target ios "$@"
