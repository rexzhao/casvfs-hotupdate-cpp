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

    zstd is linked either statically (the bundled MSVC copy, and anything on Android or iOS where
    no system package exists) or dynamically (a distro package). This notice ships either way:
    omitting it in the static case is a licence violation, and carrying an extra file in the
    dynamic case costs nothing but a paragraph of explanation.

    Deliberately not the project's own LICENSE - these are obligations someone else's code imposes,
    which is a separate question from the terms casvfs itself is offered under.
    """
    lic_dir = dist_dir / "licenses"
    lic_dir.mkdir(parents=True, exist_ok=True)

    lines = ["casvfs - third-party notices", "=" * 34, ""]
    zstd_license = ROOT / "third_party" / "msvc-zstd" / "LICENSE"
    if zstd_license.exists():
        lines += [
            "zstd (BSD-3-Clause)",
            "-" * 20,
            "Applies when this build links zstd statically. A build that links a system or external",
            "zstd instead follows that package's own terms.",
            "",
            zstd_license.read_text(encoding="utf-8").rstrip(),
            "",
        ]
    (lic_dir / "third-party-notices.txt").write_text("\n".join(lines), encoding="utf-8")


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
        for f in ["libcasvfs.so", "libcasvfs.a", "casvfs_cli"]:
            src = build_dir / f
            if src.exists():
                shutil.copy2(src, dist_dir / f)
    else:
        run(["make", "all"])
        for f in ["libcasvfs.so", "libcasvfs.a", "casvfs_cli"]:
            src = ROOT / "build" / "make" / f
            if src.exists():
                shutil.copy2(src, dist_dir / f)
    copy_headers(dist_dir)
    copy_licenses(dist_dir)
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
        cxx = "x86_64-w64-mingw32-g++" if args.arch == "x64" else "i686-w64-mingw32-g++"
        if not shutil.which(cxx):
            sys.exit(f"Error: {cxx} not found for Windows cross-compilation.")
        cfg_cmd += [
            "-DCMAKE_SYSTEM_NAME=Windows",
            f"-DCMAKE_CXX_COMPILER={cxx}",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCMAKE_SHARED_LINKER_FLAGS=-static-libgcc -static-libstdc++ -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic",
        ]
        run(cfg_cmd)
        run(["cmake", "--build", str(build_dir), "--parallel"])
        rel = build_dir

    for name in ["casvfs.dll", "libcasvfs.dll", "casvfs.lib", "libcasvfs.dll.a", "casvfs_cli.exe"]:
        p = rel / name
        if p.exists():
            shutil.copy2(p, dist_dir / p.name)
    copy_headers(dist_dir)
    copy_licenses(dist_dir)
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
    for f in ["libcasvfs.dylib", "libcasvfs.a", "casvfs_cli"]:
        src = build_dir / f
        if src.exists():
            shutil.copy2(src, dist_dir / f)
    copy_headers(dist_dir)
    copy_licenses(dist_dir)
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
