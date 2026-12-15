#!/usr/bin/env python3
"""
Unified cross-platform build driver for casvfs (.so / .dll / .dylib / .a).

Examples:
  python3 scripts/build_all.py --target linux
  python3 scripts/build_all.py --target android --ndk /path/to/android-ndk
  python3 scripts/build_all.py --target windows --arch x64
  python3 scripts/build_all.py --target macos
  python3 scripts/build_all.py --target ios
"""

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd, env=None):
    print("+", " ".join(str(c) for c in cmd), flush=True)
    subprocess.check_call(cmd, cwd=ROOT, env=env)


def copy_headers(dist_dir: Path):
    inc_dst = dist_dir / "include" / "casvfs"
    if inc_dst.exists():
        shutil.rmtree(inc_dst)
    shutil.copytree(ROOT / "include" / "casvfs", inc_dst)


def copy_licenses(dist_dir: Path):
    """Third-party notices that have to travel with the binaries in this directory.

    Both components are compiled in on every target: zstd always (the client runtime links the
    decoder amalgamation, everything else the full one) and cJSON on the offline side. A missing
    licence file is a packaging bug, not a reason to ship an empty notice, so this fails loudly.

    Deliberately not the project's own LICENSE - these are obligations someone else's code imposes,
    which is a separate question from the terms casvfs itself is offered under.
    """
    vendored = [
        ("zstd", "BSD-3-Clause", ROOT / "third_party" / "zstd" / "LICENSE"),
        ("cJSON", "MIT", ROOT / "third_party" / "cjson" / "LICENSE"),
    ]

    lines = ["casvfs - third-party notices", "=" * 34, ""]
    for name, licence, path in vendored:
        if not path.is_file():
            sys.exit(f"Error: {path} is missing. The distribution must carry this notice; "
                     f"restore the vendored licence file rather than shipping without it.")
        lines += [
            f"{name} ({licence})",
            "-" * (len(name) + len(licence) + 3),
            path.read_text(encoding="utf-8").rstrip(),
            "",
        ]

    lic_dir = dist_dir / "licenses"
    lic_dir.mkdir(parents=True, exist_ok=True)
    (lic_dir / "third-party-notices.txt").write_text("\n".join(lines), encoding="utf-8")


def copy_from_install_tree(staging: Path, dist_dir: Path, lib_prefix: str):
    """Lay an install tree out flat, the way the other dist targets are laid out.

    `cmake --install` uses a GNU-style tree (bin/, lib/, include/), while every dist/<target> here
    is flat. It also writes the versioned shared library plus its symlinks into lib/, and those
    have to be copied as symlinks - dereferencing them would produce three identical full-sized
    copies and break the DT_SONAME chain that made the versioning worth having.
    """
    collected = 0
    for lib_dir in (staging / "lib", staging / "lib64", staging / "lib32"):
        if not lib_dir.is_dir():
            continue
        for item in lib_dir.iterdir():
            if not item.name.startswith(lib_prefix):
                continue
            dst = dist_dir / item.name
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            if item.is_symlink():
                os.symlink(os.readlink(item), dst)
            else:
                shutil.copy2(item, dst)
            collected += 1
    bin_dir = staging / "bin"
    if bin_dir.is_dir():
        for item in bin_dir.iterdir():
            dst = dist_dir / item.name
            if dst.exists() or dst.is_symlink():
                dst.unlink()
            shutil.copy2(item, dst)
            collected += 1
    return collected


def require(artifacts, dist_dir: Path):
    """Fail the packaging when a promised artifact did not make it into the dist tree.

    A missing library is exactly the kind of thing that gets discovered by the person integrating
    the package, days later. Asserting here turns it into a build failure.
    """
    missing = [name for name in artifacts if not (dist_dir / name).exists()]
    if missing:
        sys.exit(f"Error: {dist_dir} is missing required artifacts: {', '.join(missing)}")


def build_linux(args):
    build_dir = ROOT / "build" / "linux"
    dist_dir = ROOT / "dist" / "linux"
    dist_dir.mkdir(parents=True, exist_ok=True)
    if shutil.which("cmake"):
        run([
            "cmake", "-S", ".", "-B", str(build_dir),
            "-DCMAKE_BUILD_TYPE=Release",
        ])
        run(["cmake", "--build", str(build_dir), "--parallel"])
        # Through `cmake --install`, not a copy of libcasvfs.so: the shared library carries
        # DT_SONAME = libcasvfs.so.1, and the linker resolves a consumer's dependency to
        # libcasvfs.so.1, not to the plain name. Copying only the plain file produces a package
        # that fails to load at runtime on the machine it was built for.
        staging = build_dir / ".install"
        if staging.exists():
            shutil.rmtree(staging)
        run(["cmake", "--install", str(build_dir), "--prefix", str(staging)])
        copy_from_install_tree(staging, dist_dir, "libcasvfs")
        shutil.rmtree(staging)
    else:
        run(["make", "all"])
        make_out = ROOT / "build" / "make"
        for pattern in ("libcasvfs.so*", "libcasvfs.a", "casvfs_cli"):
            for src in make_out.glob(pattern):
                dst = dist_dir / src.name
                if dst.exists() or dst.is_symlink():
                    dst.unlink()
                if src.is_symlink():
                    os.symlink(os.readlink(src), dst)
                else:
                    shutil.copy2(src, dst)
    copy_headers(dist_dir)
    copy_licenses(dist_dir)
    require(["libcasvfs.so", "libcasvfs.a", "casvfs_cli"], dist_dir)
    print(f"Linux artifacts ready in: {dist_dir}")


def build_android(args):
    ndk = args.ndk or os.environ.get("ANDROID_NDK_HOME") or os.environ.get("ANDROID_NDK")
    if not ndk:
        sys.exit("Error: Specify --ndk or set ANDROID_NDK_HOME.")
    toolchain = Path(ndk) / "build" / "cmake" / "android.toolchain.cmake"
    if not toolchain.exists():
        sys.exit(f"Error: Android toolchain not found at {toolchain}")

    abis = args.abis.split(",")
    dist_dir = ROOT / "dist" / "android"

    for abi in abis:
        abi = abi.strip()
        build_dir = ROOT / "build" / f"android-{abi}"
        run([
            "cmake", "-S", ".", "-B", str(build_dir),
            f"-DCMAKE_TOOLCHAIN_FILE={toolchain}",
            f"-DANDROID_ABI={abi}",
            f"-DANDROID_PLATFORM=android-{args.api_level}",
            "-DANDROID_STL=c++_static",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCASVFS_BUILD_SHARED=ON",
            "-DCASVFS_BUILD_STATIC=OFF",
            "-DCASVFS_BUILD_TOOLS=OFF",
            "-DCASVFS_BUILD_TESTS=OFF",
        ])
        run(["cmake", "--build", str(build_dir), "--parallel"])
        out_abi = dist_dir / "jniLibs" / abi
        out_abi.mkdir(parents=True, exist_ok=True)
        shutil.copy2(build_dir / "libcasvfs.so", out_abi / "libcasvfs.so")

    copy_headers(dist_dir)
    copy_licenses(dist_dir)
    for abi in (a.strip() for a in args.abis.split(",")):
        require([f"jniLibs/{abi}/libcasvfs.so"], dist_dir)
    print(f"Android .so libraries ready in: {dist_dir / 'jniLibs'}")


def build_windows(args):
    build_dir = ROOT / "build" / f"windows-{args.arch}"
    dist_dir = ROOT / "dist" / f"windows-{args.arch}"
    dist_dir.mkdir(parents=True, exist_ok=True)

    cfg_cmd = [
        "cmake", "-S", ".", "-B", str(build_dir),
    ]
    if platform.system() == "Windows":
        cfg_cmd += ["-A", "x64" if args.arch == "x64" else "Win32"]
        run(cfg_cmd)
        run(["cmake", "--build", str(build_dir), "--config", "Release", "--parallel"])
        rel = build_dir / "Release"
    else:
        # Cross-compile from Linux/macOS using MinGW-w64
        triple = "x86_64-w64-mingw32" if args.arch == "x64" else "i686-w64-mingw32"
        cxx, cc = f"{triple}-g++", f"{triple}-gcc"
        for tool in (cxx, cc):
            if not shutil.which(tool):
                sys.exit(f"Error: {tool} not found for Windows cross-compilation.")
        # The C compiler is not optional any more: zstd and cJSON are vendored C sources, and
        # without CMAKE_C_COMPILER CMake picks the host compiler and the build fails on the first
        # .c file. The static runtime flags keep the produced casvfs_cli.exe free of libgcc /
        # libstdc++ / winpthread DLLs, so it runs on a machine without MinGW installed.
        cfg_cmd += [
            "-DCMAKE_SYSTEM_NAME=Windows",
            f"-DCMAKE_C_COMPILER={cc}",
            f"-DCMAKE_CXX_COMPILER={cxx}",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_EXE_LINKER_FLAGS=-static -static-libgcc -static-libstdc++",
            "-DCMAKE_SHARED_LINKER_FLAGS=-static-libgcc -static-libstdc++ -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic",
        ]
        run(cfg_cmd)
        run(["cmake", "--build", str(build_dir), "--parallel"])
        rel = build_dir

    produced = []
    # MinGW prefixes archives with "lib" and appends ".a", so the static library arrives as
    # libcasvfs_static.a - a name MSVC never produces and the list below would have missed.
    for name in ["casvfs.dll", "libcasvfs.dll", "casvfs.lib", "casvfs_static.lib",
                 "libcasvfs_static.a", "libcasvfs.dll.a", "libcasvfs.a", "casvfs_cli.exe"]:
        p = rel / name
        if p.exists():
            shutil.copy2(p, dist_dir / p.name)
            produced.append(p.name)
    copy_headers(dist_dir)
    copy_licenses(dist_dir)
    # Both the import library and the static one: a consumer may want either, and shipping only
    # the DLL leaves anyone building against the static library stuck.
    have_import = any(n in produced for n in ("casvfs.lib", "libcasvfs.dll.a"))
    have_static = any(n in produced for n in ("casvfs_static.lib", "libcasvfs_static.a",
                                              "libcasvfs.a"))
    if not have_import:
        sys.exit(f"Error: {dist_dir} has no import library (casvfs.lib / libcasvfs.dll.a).")
    if not have_static:
        sys.exit(f"Error: {dist_dir} has no static library (casvfs_static.lib / libcasvfs.a).")
    require(["casvfs.dll", "casvfs_cli.exe"], dist_dir)
    print(f"Windows artifacts ready in: {dist_dir}")


def build_macos(args):
    build_dir = ROOT / "build" / "macos"
    dist_dir = ROOT / "dist" / "macos"
    dist_dir.mkdir(parents=True, exist_ok=True)
    run([
        "cmake", "-S", ".", "-B", str(build_dir),
        "-DCMAKE_BUILD_TYPE=Release",
        "-DCMAKE_OSX_ARCHITECTURES=arm64;x86_64",
    ])
    run(["cmake", "--build", str(build_dir), "--parallel"])
    # Same reason as Linux: the dylib is versioned and consumers link against its install name, so
    # the versioned file and its symlinks have to travel together.
    staging = build_dir / ".install"
    if staging.exists():
        shutil.rmtree(staging)
    run(["cmake", "--install", str(build_dir), "--prefix", str(staging)])
    copy_from_install_tree(staging, dist_dir, "libcasvfs")
    shutil.rmtree(staging)
    copy_headers(dist_dir)
    copy_licenses(dist_dir)
    require(["libcasvfs.dylib", "libcasvfs.a", "casvfs_cli"], dist_dir)
    print(f"macOS universal artifacts ready in: {dist_dir}")


def build_ios(args):
    dist_dir = ROOT / "dist" / "ios"
    dist_dir.mkdir(parents=True, exist_ok=True)

    dev_dir = ROOT / "build" / "ios-device"
    sim_dir = ROOT / "build" / "ios-sim"

    run([
        "cmake", "-S", ".", "-B", str(dev_dir),
        "-DCMAKE_SYSTEM_NAME=iOS",
        "-DCMAKE_OSX_ARCHITECTURES=arm64",
        "-DCMAKE_OSX_DEPLOYMENT_TARGET=13.0",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DCASVFS_BUILD_SHARED=OFF", "-DCASVFS_BUILD_STATIC=ON",
        "-DCASVFS_BUILD_TOOLS=OFF", "-DCASVFS_BUILD_TESTS=OFF",
    ])
    run(["cmake", "--build", str(dev_dir), "--parallel"])

    run([
        "cmake", "-S", ".", "-B", str(sim_dir),
        "-DCMAKE_SYSTEM_NAME=iOS",
        "-DCMAKE_OSX_SYSROOT=iphonesimulator",
        "-DCMAKE_OSX_ARCHITECTURES=arm64;x86_64",
        "-DCMAKE_OSX_DEPLOYMENT_TARGET=13.0",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DCASVFS_BUILD_SHARED=OFF", "-DCASVFS_BUILD_STATIC=ON",
        "-DCASVFS_BUILD_TOOLS=OFF", "-DCASVFS_BUILD_TESTS=OFF",
    ])
    run(["cmake", "--build", str(sim_dir), "--parallel"])

    for archive in (dev_dir / "libcasvfs.a", sim_dir / "libcasvfs.a"):
        if not archive.is_file():
            sys.exit(f"Error: {archive} was not produced; the xcframework cannot be assembled.")

    copy_headers(dist_dir)
    copy_licenses(dist_dir)
    xcfw = dist_dir / "casvfs.xcframework"
    if xcfw.exists():
        shutil.rmtree(xcfw)
    run([
        "xcodebuild", "-create-xcframework",
        "-library", str(dev_dir / "libcasvfs.a"), "-headers", str(dist_dir / "include"),
        "-library", str(sim_dir / "libcasvfs.a"), "-headers", str(dist_dir / "include"),
        "-output", str(xcfw),
    ])
    print(f"iOS XCFramework ready in: {xcfw}")


def main():
    p = argparse.ArgumentParser(description="Build casvfs native library for mobile and PC.")
    p.add_argument("--target", required=True, choices=["linux", "android", "windows", "macos", "ios"])
    p.add_argument("--ndk", default="", help="Path to Android NDK (or set ANDROID_NDK_HOME)")
    p.add_argument("--abis", default="arm64-v8a,armeabi-v7a,x86_64", help="Comma-separated Android ABIs")
    p.add_argument("--api-level", default="21", help="Android minSdkVersion (default: 21)")
    p.add_argument("--arch", default="x64", choices=["x64", "x86"], help="Windows target architecture")
    # zstd is a hard dependency now (it is the only compression the wire format has), so there
    # is nothing to switch. The flag is accepted and ignored so existing invocations keep
    # working.
    p.add_argument("--use-zstd", action="store_true", help=argparse.SUPPRESS)
    args = p.parse_args()

    dispatch = {
        "linux": build_linux,
        "android": build_android,
        "windows": build_windows,
        "macos": build_macos,
        "ios": build_ios,
    }
    dispatch[args.target](args)


if __name__ == "__main__":
    main()
