# casvfs — FastCDC + CAS 游戏热更新只读虚拟文件系统（跨平台 C++17 库与工具链）

`casvfs` 是一套引擎无关、零强制外部依赖的 C++17 跨平台只读虚拟文件系统（VFS）与增量热更新核心库，支持一键构建移动端（Android `.so`、iOS `.xcframework`/`.a`）和 PC 端（Windows `.dll`/`.lib`、Linux `.so`、macOS Universal `.dylib`）原生库，并提供离线打包 CLI、全流程测试 CLI（`casvfs_cli`）与 Unity 2019+ C# `CasChunkStream` 薄壳适配。

## 核心架构与特性

| 模块 | 实现文件 | 设计要点 |
| :--- | :--- | :--- |
| **FastCDC 分块** | `include/casvfs/fastcdc.hpp`, `src/fastcdc.cpp` | Gear Hash 滚动哈希、Cut-point Skipping、双掩码归一化（MaskS / MaskL），默认 `Min=32KB / Avg=128KB / Max=512KB` |
| **智能压缩与回退** | `include/casvfs/codec.hpp`, `src/codec.cpp` | 先切块后压缩；若压缩后体积 `>=` 原始体积自动回退 `Raw`（`flags` bit0=0）。默认内置零依赖 LZ77，可通过 `-DCASVFS_USE_ZSTD=ON` 链接 `libzstd` |
| **加盐收敛加密** | `include/casvfs/crypto.hpp`, `src/crypto.cpp` | 零依赖官方规范 BLAKE3（标准 + `Keyed`）与 RFC 8439 ChaCha20-Poly1305；`K = BLAKE3_Keyed(GlobalSalt, P)`，全 0 Nonce 确定性 AEAD 加密，`ChunkID = BLAKE3(C)`，支持 DomainSalt 混合隔离 |
| **分级信封 Manifest** | `include/casvfs/manifest.hpp`, `src/manifest.cpp` | v3 线格式（`fmt_ver=3`，旧版清单一律拒收）：公开 `download_plan` + 分级 `envelopes`（版本绑定 AAD 如 `v201:key20101` 防跨版本重放，打开前先比对 `expected_aad`）；`ChunkRef` 只存 `plan_index/enc_key/raw_len/flags`（41B/块，`chunk_id`、`comp_len`、`raw_offset` 由 `download_plan` 与块序还原），信封明文先压缩再加密，清单体积实测下降约 1/3；`FileEntry` 带分类 Tag（与 `tag_table` 一起锁在 AEAD 信封内）；支持预下载静默落盘、下发 32B 密钥毫秒级秒开与后续版本无损回迁 |
| **文件 Tag 与可选包** | `include/casvfs/subscriptions.hpp`, `src/subscriptions.cpp`, `src/vfs.cpp` | 打包侧 `TagResolver` 回调 / `--file-list` 严格白名单；运行期 `SyncFilter`（tag ∪ 单文件）按需同步、`is_file_ready` / `file_missing_bytes` / `list_files_by_tag` 纯内存查询；`subscriptions.bin`（原子写 + CRC32）为订阅唯一真值，模式 B GC 只标活订阅或 pin 的已解锁文件块，未解锁信封整片兜底保护 |
| **分卷容器与索引** | `include/casvfs/volume_store.hpp`, `src/volume_store.cpp` | 256MB 只追加分卷 `vol_XXXX.dat` + 44 字节定长帧头（`Magic 4B \| ChunkID 32B \| CompLen 4B \| CRC32 4B`）、内存 HashMap 索引、损坏尾帧自动截断重建与三段式崩溃安全提交 |
| **流式 VFS 与 LRU** | `include/casvfs/vfs.hpp`, `include/casvfs/lru_cache.hpp`, `src/vfs.cpp` | `open / read_at / close` 二分定位 + 线程安全字节预算 LRU 明文缓存（默认 32MB）、HTTP Range 区间合并计划、EOF 优雅截断、例外资源按需导出 `extract_to_file`（含整文件 BLAKE3 校验与原子重命名） |
| **分卷垃圾回收** | `src/volume_store.cpp`, `src/vfs.cpp` | Mark-Sweep-Compact 策略：联合标记 `current_manifest`（及持久化的回滚清单与所有 `pending` 预下载清单）；`DeadRatio==100%` 先更新索引再删盘，`>35%` 搬迁存活块并限制单次压缩卷数 |
| **极简 C ABI & Unity** | `include/casvfs/casvfs_c.h`, `src/casvfs_c.cpp`, `bindings/unity/CasChunkStream.cs` | 隐藏内部符号，仅导出 `CASVFS_API` C 接口，直接对接 Unity 2019 `AssetBundle.LoadFromStream / LoadFromStreamAsync` |
| **全流程测试 CLI** | `tools/casvfs_cli.cpp` | 一站式端到端测试工具：`pack`、`plan`（生成下载列表/Range 计划）、`sync`（直读本地 CDN 块包替代 HTTP 执行下载提交）、`dump`（按虚拟路径导出明文文件并校验哈希）、`ls`、`add-key`、`activate`、`gc`、`subscribe`/`unsubscribe`/`pin`/`unpin`、`rebuild-index`、`inspect`、`diff-dedup`、`genkey` |
| **离线打包 CLI** | `tools/casvfs_ingest.cpp`, `tools/file_list.hpp` | `pack`（含 `--file-list` 白名单与 Tag 映射）、`inspect`、`diff-dedup`、`genkey` |
| **AB 压缩判定与解压** | `tools/abconv.cpp`, `third_party/abconv/` | `probe`（判定 UnityFS / LZ4·LZ4HC·LZMA·None、块统计、布局）、`extract`（只解压出数据流）、`rewrite`（重封为未压缩 UnityFS，与 Unity `UncompressedAssetBundle` 产物同布局）、`batch`（从 stdin 读 `in<TAB>out`，并行调度交给脚本）。同一份实现也以 `ab_rewrite_memory()`（`tools/ab_rewrite.hpp`）暴露给 `pack --ab-rewrite` 内存内解压；解码器来自 Unity 2019.4.25f1 源码树，详见 [`docs/abconv.md`](docs/abconv.md) |

## 跨平台构建指南（.so / .dll / .dylib / .a）

项目同时提供 `CMakeLists.txt`、`CMakePresets.json`、统一 Python 构建脚本 `scripts/build_all.py` 以及免 CMake 的 `Makefile`。

### 1. Android（生成 `libcasvfs.so`，含 Android 15 16KB 页对齐）

> **NDK 要求：r22 或更高。** 库用到 `std::filesystem`，而 NDK 的预编译 libc++ 直到 r22
> （LLVM 11）才提供它；r19c / r21e 在链接期报 `undefined reference to
> std::__ndk1::__fs::filesystem::...`。r22 同时把最低 API 抬到 21（随附工具链不含
> android19 的目标），与下面的 `android-21` 预设一致。
>
> 这与 Unity 2019 并不冲突：Unity 的 IL2CPP 可以继续用它自带的 r19/r21，本库是预编译
> `.so`，静态链接自己的 libc++（`readelf -d` 里没有 `libc++_shared.so`），运行时混用安全。
> 代价是宿主 App 的 minSdk 需要 ≥ 21。
>
> Windows 侧的路径处理：库的每一条路径都是 UTF-8，两个 CLI 在 `main()` 入口用
> `GetCommandLineW` 取回 UTF-16 命令行再转成 UTF-8（`tools/utf8_argv.hpp`）。不走「把
> ANSI argv 转回 UTF-8」那条路：系统代码页之外的字符（emoji、西里尔字母……）在 `main()`
> 之前就已经被替换成 `?`，事后无法还原。所以 `--in D:\中文\assets\😀` 这类参数可用。

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk   # r22+
./scripts/build_android.sh
# 产物位置：dist/android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libcasvfs.so
```

或使用 CMake Preset：

```bash
cmake --preset android-arm64
cmake --build --preset android-arm64
```

### 2. Windows（生成 `casvfs.dll` / `casvfs.lib` / `casvfs_cli.exe` / `casvfs_ingest.exe`）

在 Windows（MSVC）下运行：

```bat
scripts\build_windows.bat
REM 产物位置：dist\windows-x64\casvfs.dll
```

在 Linux / macOS 下使用 MinGW-w64 交叉编译 Windows `.dll`：

```bash
python3 scripts/build_all.py --target windows --arch x64
```

### 3. Linux（生成 `libcasvfs.so` / `libcasvfs.a` / `casvfs_cli` / `casvfs_ingest` / `abconv`）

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

## Unity AB 预处理工具（`abconv`）

热更包上线前通常要把 Unity 打出来的 LZ4/LZMA 压缩 `AssetBundle` 解成未压缩/纯数据流
再交给 `casvfs_ingest pack`。`abconv` 就是这一步的离线工具，**只做单文件的判定与解压**，
遍历与并行由脚本负责：

```bash
./build/make/abconv probe   D:/vfs/update/261110/common/animations/ani_01.prefab
./build/make/abconv rewrite <in> <out>              # 未压缩 UnityFS
./build/make/abconv extract <in> <out.raw>          # 纯数据流
./build/make/abconv batch   rewrite < list.tsv       # 每行 "in<TAB>out"
```

> 格式细节、退出码、输出字段与验证记录见 **[docs/abconv.md](docs/abconv.md)**。

## 端到端测试命令行工具（`casvfs_cli`）使用示例

> 完整命令参考、参数默认值、MSVC 构建产物位置与常见坑见 **[docs/casvfs_cli.md](docs/casvfs_cli.md)**。

`casvfs_cli` 支持不依赖 HTTP 服务器，直接读取本地 CDN 块包文件完成打包、生成增量下载列表、模拟 Range 下载落盘、预发布解锁、导出明文文件与分卷 GC 的全链路测试：

```bash
# 1. 生成 32 字节测试密钥/盐值
SALT=$(./build/make/casvfs_cli genkey "ProdGlobalSalt_v1")
PUB_KEY=$(./build/make/casvfs_cli genkey "PublicEnvelopeKey_0")
EVT_KEY=$(./build/make/casvfs_cli genkey "ReleaseKey_20101")

# 2. 从指定输入目录打包 v100，产出 manifest_v0100.bin 与 cdn_pack_v0100.bin
./build/make/casvfs_cli pack \
  --in ./assets_v100 --out ./cdn_out --version 100 \
  --salt "$SALT" --key "0:$PUB_KEY"

# 3. 根据客户端当前资源目录 ./client_store 与目标清单生成下载列表（支持 --verbose 与 --json）
./build/make/casvfs_cli plan \
  --store ./client_store --manifest ./cdn_out/manifest_v0100.bin --verbose

# 4. 执行下载（直读 ./cdn_out/cdn_pack_vXXXX.bin 替代 HTTP Range）并三段式提交激活
./build/make/casvfs_cli sync \
  --store ./client_store --cdn ./cdn_out \
  --manifest ./cdn_out/manifest_v0100.bin --key "0:$PUB_KEY"

# 5. 查看当前已解锁虚拟文件列表，并将指定文件 dump 到本地磁盘（自动校验整文件 BLAKE3）
./build/make/casvfs_cli ls --store ./client_store
./build/make/casvfs_cli dump \
  --store ./client_store --file ab/scene_01.ab --out ./dumped_scene_01.ab

# 6. 打包 v201（复用 v100 历史块，并将 event/ 放入 20101 预发布信封）
./build/make/casvfs_cli pack \
  --in ./assets_v201 --out ./cdn_out --version 201 \
  --salt "$SALT" --key "0:$PUB_KEY" --key "20101:$EVT_KEY" \
  --rule "event/:20101" --prev-manifest ./cdn_out/manifest_v0100.bin

# 7. 查看增量下载计划并执行预下载（默认只下块不切版本，GC 自动保护这批块）
./build/make/casvfs_cli plan --store ./client_store --manifest ./cdn_out/manifest_v0201.bin
./build/make/casvfs_cli sync --store ./client_store --cdn ./cdn_out --manifest ./cdn_out/manifest_v0201.bin
./build/make/casvfs_cli gc   --store ./client_store

# 8. 开服下发 32B 活动密钥并切换版本（零下载秒开），随后 dump 活动文件
#    顺序重要：key 先到位，切版本后 gated 文件才立即可见
./build/make/casvfs_cli add-key  --store ./client_store --key "20101:$EVT_KEY"
./build/make/casvfs_cli activate --store ./client_store --version 201
./build/make/casvfs_cli dump     --store ./client_store --file event/boss_201.ab --out ./dumped_boss.ab
```

## Unity 2019 接入示例

将构建好的 `casvfs.dll`（Windows）、`libcasvfs.so`（Android `Plugins/Android/libs/<abi>/`）或 `casvfs.xcframework`（iOS）与 `bindings/unity/CasChunkStream.cs` 放入 Unity 工程：

```csharp
using CasVfs.Unity;
using UnityEngine;

// 字符串参数是 UTF-8 byte[]（.NET Standard 2.0 没有 UnmanagedType.LPUTF8Str），
// 用 NativeMethods.Utf8() 转换；null 保持 null，供"先问长度"的调用使用。
IntPtr engine = NativeMethods.casvfs_create(
    NativeMethods.Utf8(Application.persistentDataPath + "/cas_store"),
    256UL * 1024UL * 1024UL,
    32U * 1024U * 1024U);

NativeMethods.casvfs_add_key(engine, 0, publicKey32);
NativeMethods.casvfs_activate_manifest_bytes(engine, manifestBytes, (UIntPtr)manifestBytes.Length, 1);

// 直接流式加载未压缩 / LZ4 AssetBundle（注意在 AssetBundle.Unload 之前保持 stream 存活）
var stream = new CasChunkStream(engine, "ab/scene_01.ab");
var bundle = AssetBundle.LoadFromStream(stream, 0, 128 * 1024);
```
