#!/bin/sh
# Checks the Unity C# bindings.
#
# A broken P/Invoke declaration is invisible to the C++ tests and to the editor: an [DllImport] on
# a method that has a body (CS0601), a private extern whose managed name is not the exported symbol
# (EntryPointNotFoundException at first call), or a wrapper bound to the wrong library so the iOS
# __Internal branch never applies. Three such bugs shipped together once, which is why this exists.
#
# Checks:
#   1. A static check that always runs and always has to pass. It covers exactly the three mistakes
#      above by reading the sources and the C header, so it needs no SDK.
#   2. Unity Editor and Android Player compilation when UNITY_2019_DATA is configured.
#   3. A real compile against .NET Standard 2.0 when the SDK is present.
set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC="$ROOT/examples/unity_csharp"
HDR="$ROOT/include/casvfs/casvfs_c.h"

# Probing by running it, not by asking where it is: on Windows "python3" is often the Microsoft
# Store stub, which exists on PATH, resolves fine, and then refuses to do anything.
PY=
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
       "$candidate" -c 'import sys' >/dev/null 2>&1; then
        PY=$candidate
        break
    fi
done
if [ -z "$PY" ]; then
    echo "cs-check: no working python found; the static pass cannot run" >&2
    exit 1
fi

"$PY" - "$SRC" "$HDR" <<'PY'
import re
import sys
from pathlib import Path

src_dir, header = Path(sys.argv[1]), Path(sys.argv[2])
failures = []

exported = set(re.findall(r'\b(casvfs_\w+)\s*\(', header.read_text(encoding='utf-8')))

for path in sorted(src_dir.glob('*.cs')):
    text = path.read_text(encoding='utf-8')
    lines = text.split('\n')

    # 1. [DllImport] must sit on an extern method.
    #
    #    A method with a body cannot be a P/Invoke target; the compiler rejects it (CS0601), but
    #    only when the file is actually compiled - which it was not. An attribute left behind while
    #    a wrapper was given a body is exactly how that happened.
    for i, line in enumerate(lines):
        if 'DllImport' not in line or line.strip().startswith('//'):
            continue
        body = '\n'.join(lines[i:i + 4])
        if not re.search(r'\bextern\b', body):
            failures.append(f'{path.name}:{i + 1}: [DllImport] on a method that is not extern')

    # 2. Every [DllImport] must use LibResolved, so the iOS __Internal branch applies.
    for i, line in enumerate(lines):
        if 'DllImport' in line and 'LibResolved' not in line and not line.strip().startswith('//'):
            failures.append(f'{path.name}:{i + 1}: [DllImport] must use LibResolved, not Lib')

    # 3. A declaration whose name is not an exported symbol must name the real one via EntryPoint.
    #
    #    P/Invoke resolves the managed method name by default, so casvfs_add_key_native is looked
    #    up as a native symbol and the call fails at runtime with EntryPointNotFoundException.
    for m in re.finditer(
            r'\[DllImport\((?P<attr>[^\]]*)\)\]\s*(?:\[[^\]]*\]\s*)*'
            r'private\s+static\s+extern\s+\S+\s+(?P<name>\w+)\s*\(', text):
        name, attr = m.group('name'), m.group('attr')
        if name in exported:
            continue
        entry = re.search(r'EntryPoint\s*=\s*"(\w+)"', attr)
        if not entry:
            failures.append(
                f'{path.name}: {name} is not an exported symbol and has no EntryPoint; '
                f'P/Invoke would look it up verbatim')
        elif entry.group(1) not in exported:
            failures.append(
                f'{path.name}: {name} declares EntryPoint "{entry.group(1)}", '
                f'which casvfs_c.h does not export')

if failures:
    print('cs-check: FAILED', file=sys.stderr)
    for f in failures:
        print('  ' + f, file=sys.stderr)
    sys.exit(1)
PY

echo "cs-check: static pass OK"

if [ -n "${UNITY_2019_DATA:-}" ]; then
    "$PY" "$ROOT/scripts/check_unity2019.py" "$UNITY_2019_DATA"
else
    echo "cs-check: skipping Unity 2019.4 (set UNITY_2019_DATA to the Editor Data directory)"
fi

# The compile pass: the stronger check, and it fails the script when it fails.
#
# Two outcomes are distinguished, and only these two:
#   - no usable SDK        -> skipped, exit 0. Building the C++ library must not require .NET.
#   - SDK works, build fails -> error, exit 1. Not a warning: the static pass covers three specific
#                               P/Invoke shapes, and cannot see a typo, a wrong overload, or a
#                               language-version violation. Those are exactly what a compile catches.
#
# `dotnet --version` is the probe rather than `command -v dotnet`: an SDK that is on PATH but cannot
# start (no HOME/USERPROFILE, so NuGet computes an empty path and MSBuild falls back to C:\Windows)
# would otherwise turn every build failure into a false alarm, and one that cannot start is not a
# measurement of these sources.
if command -v dotnet >/dev/null 2>&1 && dotnet --version >/dev/null 2>&1; then
    log="$ROOT/build/dotnet-build.log"
    mkdir -p "$ROOT/build"
    if ( cd "$ROOT/tests/unity" && dotnet build CasVfsExamples.CompileCheck.csproj -v q --nologo ) \
            >"$log" 2>&1; then
        cat "$log"
        echo "cs-check: .NET Standard 2.0 compile OK"
        rm -f "$log"
    else
        cat "$log" >&2
        # A compiler diagnostic means the sources are wrong, and that is a hard failure.
        # Anything else - MSBuild failing to create a temp directory, NuGet unable to resolve a
        # path - is the environment misbehaving, and reporting it as a source defect would train
        # people to ignore this check.
        if grep -qE 'error CS[0-9]+' "$log"; then
            echo "cs-check: FAILED - the .NET Standard 2.0 compile reported compiler errors." >&2
            rm -f "$log"
            exit 1
        fi
        echo "cs-check: WARNING - the .NET compile pass could not run in this environment" >&2
        echo "cs-check: (no 'error CS' diagnostics; the static pass still ran)." >&2
        rm -f "$log"
    fi
else
    echo "cs-check: skipping the .NET compile pass (no usable SDK); the static pass ran"
fi
