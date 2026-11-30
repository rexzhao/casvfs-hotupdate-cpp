# casvfs — FastCDC + CAS 游戏热更新只读虚拟文件系统（跨平台 C++17 库与工具链）

`casvfs` 是一套引擎无关、零强制外部依赖的 C++17 跨平台只读虚拟文件系统（VFS）与增量热更新核心库，支持一键构建移动端（Android `.so`、iOS `.xcframework`/`.a`）和 PC 端（Windows `.dll`/`.lib`、Linux `.so`、macOS Universal `.dylib`）原生库，并提供离线打包 CLI 工具与 Unity 2019+ C# `CasChunkStream` 薄壳适配。

## 核心架构与特性

| 模块 | 实现文件 | 设计要点 |
| :--- | :--- | :--- |
| **FastCDC 分块** | `include/casvfs/fastcdc.hpp`, `src/fastcdc.cpp` | Gear Hash 滚动哈希、Cut-point Skipping、双掩码归一化（MaskS / MaskL），默认 `Min=32KB / Avg=128KB / Max=512KB` |
| **智能压缩与回退** | `include/casvfs/codec.hpp`, `src/codec.cpp` | 先切块后压缩；若压缩后体积 `>=` 原始体积自动回退 `Raw`（`flags` bit0=0）。默认内置零依赖 LZ77，可通过 `-DCASVFS_USE_ZSTD=ON` 链接 `libzstd` |
| **加盐收敛加密** | `include/casvfs/crypto.hpp`, `src/crypto.cpp` | 零依赖官方规范 BLAKE3（标准 + `Keyed`）与 RFC 8439 ChaCha20-Poly1305；`K = BLAKE3_Keyed(GlobalSalt, P)`，全 0 Nonce 确定性 AEAD 加密，`ChunkID = BLAKE3(C)`，支持 DomainSalt 混合隔离 |
| **分级信封 Manifest** | `include/casvfs/manifest.hpp`, `src/manifest.cpp` | 公开 `download_plan` + 分级 `envelopes`（带版本绑定 AAD 如 `v201:key20101`），支持预下载静默落盘、下发 32B 密钥毫秒级秒开与后续版本无损回迁 |
| **分卷容器与索引** | `include/casvfs/volume_store.hpp`, `src/volume_store.cpp` | 256MB 只追加分卷 `vol_XXXX.dat` + 44 字节定长帧头（`Magic 4B \| ChunkID 32B \| CompLen 4B \| CRC32 4B`）、内存 HashMap 索引、损坏时顺序扫描重建与三段式崩溃安全提交 |
| **流式 VFS 与 LRU** | `include/casvfs/vfs.hpp`, `include/casvfs/lru_cache.hpp`, `src/vfs.cpp` | `open / read_at / close` 二分定位 + 线程安全字节预算 LRU 明文缓存（默认 32MB）、HTTP Range 区间合并计划、EOF 优雅截断、例外资源按需导出 `extract_to_file` |
| **分卷垃圾回收** | `src/volume_store.cpp`, `src/vfs.cpp` | Mark-Sweep-Compact 策略：联合标记 `current_manifest`（及回滚清单）与所有 `pending` 预下载清单；`DeadRatio==100%` 直接删除，`>35%` 搬迁存活块并限制单次压缩卷数 |
| **极简 C ABI & Unity** | `include/casvfs/casvfs_c.h`, `src/casvfs_c.cpp`, `bindings/unity/CasChunkStream.cs` | 隐藏内部符号，仅导出 `CASVFS_API` C 接口，直接对接 Unity 2019 `AssetBundle.LoadFromStream / LoadFromStreamAsync` |
| **离线打包 CLI** | `tools/casvfs_ingest.cpp` | `pack`（字典序扫描 + 跨版本去重 + 合并 CDN 包 `cdn_pack_vXXXX.bin`）、`inspect`、`diff-dedup`（AB 确定性/复用率验证）、`genkey` |

## 跨平台构建指南（.so / .dll / .dylib / .a）

项目同时提供 `CMakeLists.txt`、`CMakePresets.json`、统一 Python 构建脚本 `scripts/build_all.py` 以及免 CMake 的 `Makefile`。

### 1. Android（生成 `libcasvfs.so`，含 Android 15 16KB 页对齐）

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk
./scripts/build_android.sh
# 产物位置：dist/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libcasvfs.so
```

或使用 CMake Preset：

```bash
cmake --preset android-arm64
cmake --build --preset android-arm64
```

### 2. Windows（生成 `casvfs.dll` / `casvfs.lib` / `casvfs_ingest.exe`）

在 Windows（MSVC）下运行：

```bat
scripts\build_windows.bat
REM 产物位置：dist\windows-x64\casvfs.dll
```

在 Linux / macOS 下使用 MinGW-w64 交叉编译 Windows `.dll`：

```bash
python3 scripts/build_all.py --target windows --arch x64
```

### 3. Linux（生成 `libcasvfs.so` / `libcasvfs.a` / `casvfs_ingest`）

```bash
./scripts/build_linux.sh
# 或免 CMake 直接构建并运行测试：
make all && make test
```

### 4. macOS（Universal `arm64 + x86_64` `.dylib`）与 iOS（`casvfs.xcframework`）

```bash
./scripts/build_macos.sh
./scripts/build_ios.sh
```

### 启用系统 `libzstd`（可选）

默认零依赖编译（内置 LZ77 帧压缩）；若生产环境已安装 `libzstd`，附加 `--use-zstd`（或 `-DCASVFS_USE_ZSTD=ON`）即可无缝切换至 Zstd：

```bash
python3 scripts/build_all.py --target linux --use-zstd
```

## 离线打包 CLI 使用示例

```bash
# 1. 生成 32 字节测试密钥/盐值
SALT=$(./build/make/casvfs_ingest genkey "ProdGlobalSalt_v1")
PUB_KEY=$(./build/make/casvfs_ingest genkey "PublicEnvelopeKey_0")
EVT_KEY=$(./build/make/casvfs_ingest genkey "ReleaseKey_20101")

# 2. 打包 v100 并产出 manifest_v0100.bin 与 cdn_pack_v0100.bin
./build/make/casvfs_ingest pack \
  --in ./assets_v100 --out ./cdn_out --version 100 \
  --salt "$SALT" --key "0:$PUB_KEY"

# 3. 打包 v201（复用 v100 历史块，并将 event/ 目录放入 20101 预发布信封）
./build/make/casvfs_ingest pack \
  --in ./assets_v201 --out ./cdn_out --version 201 \
  --salt "$SALT" --key "0:$PUB_KEY" --key "20101:$EVT_KEY" \
  --rule "event/:20101" --prev-manifest ./cdn_out/manifest_v0100.bin

# 4. 检查两版未压缩 AssetBundle 的 FastCDC 块复用率（健康管线应 > 90%）
./build/make/casvfs_ingest diff-dedup --old ./ab_v1.ab --new ./ab_v2.ab
```

## Unity 2019 接入示例

将构建好的 `casvfs.dll`（Windows）、`libcasvfs.so`（Android `Plugins/Android/libs/<abi>/`）或 `casvfs.xcframework`（iOS）与 `bindings/unity/CasChunkStream.cs` 放入 Unity 工程：

```csharp
using CasVfs.Unity;
using UnityEngine;

IntPtr engine = NativeMethods.casvfs_create(
    Application.persistentDataPath + "/cas_store",
    256UL * 1024UL * 1024UL,
    32U * 1024U * 1024U);

NativeMethods.casvfs_add_key(engine, 0, publicKey32);
NativeMethods.casvfs_activate_manifest_bytes(engine, manifestBytes, (UIntPtr)manifestBytes.Length, 1);

// 直接流式加载未压缩 / LZ4 AssetBundle（注意在 AssetBundle.Unload 之前保持 stream 存活）
var stream = new CasChunkStream(engine, "ab/scene_01.ab");
var bundle = AssetBundle.LoadFromStream(stream, 0, 128 * 1024);
```
