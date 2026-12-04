# abconv — UnityFS AssetBundle 压缩判定与解压

给热更打包链路做**离线预处理**的小工具：判定一个文件是不是 UnityFS 包、用的是哪种压缩，
并把它解压成**未压缩 UnityFS** 或**纯数据流**。

只做单文件的两件事，**文件遍历 / 并行调度 / 校验 / 删源文件全部交给脚本**：

| 子命令 | 作用 | 是否产出文件 |
|---|---|---|
| `probe` | 判定压缩类型、块统计、布局，给出 `verdict` | 否 |
| `extract` | 只解压，输出解码后的原始字节流（不含容器头） | 是 |
| `rewrite` | 解压后重新封装为「所有块都不压缩」的 UnityFS | 是 |
| `batch` | 从 stdin 读 `in<TAB>out` 行，逐行处理并逐行报结果 | 是 |

---

## 1. 为什么需要它

线上资源目录（`D:\vfs\update\26xxxx`）里的 AB **全部是 LZ4HC 块压缩**：

```
230,454 个 UnityFS 文件：flags 一律 0x43 = blocksInfo LZ4HC | directory 与块合并
         0 个 LZMA、0 个 LZ4、0 个加密壳
 20,170 个非 AB 文件（.mp3 / .zip / .json / .enc …）散落在同一棵树里
```

所以：

* **必须先判定**，否则脚本会把 `.mp3` 当成包来喂，白白报错；
* 解压只要 LZ4 block 解码，不需要任何自定义算法；
* 转未压缩后体积**实测膨胀约 1.8x**（53 GB 目录 → 约 88 GB），必须"解压一个删一个"。

## 2. 构建

```bash
# CMake（产物 <builddir>/abconv[.exe]）
cmake -S . -B build/cmake -DCASVFS_BUILD_TESTS=OFF
cmake --build build/cmake --target abconv

# Makefile（产物 build/make/abconv）
make build/make/abconv
```

构建由两个目标组成：

| 目标 | 内容 | 谁链接 |
|---|---|---|
| `abconv_rewrite`（CMake 静态库） | `tools/ab_bundle.cpp`、`tools/ab_rewrite.cpp` + `third_party/abconv` 的解码器 | `abconv` 与 `casvfs_cli` |
| `abconv`（可执行） | `tools/abconv.cpp`（只做参数与文件 IO） | — |

`casvfs_cli` 也链接同一份实现，所以 `pack --ab-rewrite` 不需要额外二进制，也不必再写第二个 UnityFS 解析器。
解码器全部来自 `third_party/abconv/`（从 Unity 2019.4.25f1 源码树 `External/Compression/` 拷入），零外部依赖；
CMake 中按需 `enable_language(C)`，纯库构建不需要 C 编译器。

## 3. 用法

```bash
abconv probe   <in>
abconv rewrite <in> <out> [--blocksinfo raw|keep]
abconv extract <in> <out.raw>
abconv batch   [rewrite|extract] [--blocksinfo raw|keep]  < list.tsv
```

路径一律按 **UTF-8** 解析（Windows 上经 `tools/utf8_argv.hpp` 从 `GetCommandLineW` 重建，
文件 IO 走 `casvfs::fsutf8::wide_from_utf8` + `_wfopen`），中文目录可用。

### 退出码

| 码 | 含义 |
|---|---|
| 0 | 成功（含 `SKIP`） |
| 2 | 参数错误 |
| 3 | IO 失败（打不开输入 / 建不了输出） |
| 4 | 不是 UnityFS，或格式不支持 |
| 5 | 解压或尺寸校验失败（半成品输出已删除） |

### `probe` 输出（制表符分隔）

```
path    D:/vfs/update/261110/common/animations/ani_01.prefab
format  UnityFS  version  7   revision  2019.4.25f1c1
flags   0x43  blocksInfoCompression  LZ4HC  directoryCombined  1  infoAtEnd  0
layout  header  64  blocksInfo  64  size  91  dataOffset  129
blocks  1  plain  88024  compressed  19741  ratio  0.2243
blockfmt  LZ4HC  1
nodes   1
node    0  88024  0x4  CAB-f8696e289e9b5741b1334bd5ab1beee8
verdict convertible            # 或 already-uncompressed
```

脚本侧典型判断：`grep -q '^verdict.convertible'` 才继续；`format` 缺失即非 AB。

### `batch` 输出（每 job 一行）

```
OK<TAB><in><TAB><out><TAB><sourceCompression><TAB><inBytes><TAB><outBytes>
SKIP<TAB><in><TAB>-<TAB>already-uncompressed
ERR<TAB><in><TAB>-<TAB><reason>
```

单进程顺序处理，**并行由调用方起多个进程**（无共享状态，天然可并行，实测单进程约 780 MB/s）。
Windows 下 stdout 已强制二进制模式，输出只有 `\n`，可直接 `awk -F'\t'`。

## 4. 复用（内存进、内存出）

`pack` 需要在内存里解压、不落临时文件，所以同一份实现也暴露成函数（`tools/ab_rewrite.hpp`）：

```cpp
#include "ab_rewrite.hpp"   // 仅头文件，无 casvfs 依赖

std::vector<uint8_t> out;
std::string err;
AbRewriteOptions opt;                    // raw_blocks_info = true, max_input_bytes = 0
switch (ab_rewrite_memory(in, len, opt, out, err)) {
    case AbRewriteResult::NotABundle:    /* 原样打包 */ break;
    case AbRewriteResult::AlreadyPlain:  /* 原样打包，幂等 */ break;
    case AbRewriteResult::Rewritten:     /* 用 out */ break;
    case AbRewriteResult::TooLarge:      /* 超上限，原样打包并计数 */ break;
    case AbRewriteResult::Unsupported:   /* 原样打包并计数 */ break;
    case AbRewriteResult::Corrupt:       /* 应当报错，不要静默透传 */ break;
}
```

保证：

- **确定性**：同一输入 + 同一选项 → 逐字节相同的输出（无时间戳/路径/随机）；1/2/4/8 线程与多次独立进程实测结果一致。
- **幂等**：判定只看**块表**（所有块 `kCompressNone` 即 `AlreadyPlain`），与 `raw_blocks_info` 无关；
  两种模式产出的包再次进来都是 `AlreadyPlain`，不会来回翻转，也不会二次膨胀。
- **不改输入**：`in` 为 `const`，`out` 直接覆盖赋值。`NotABundle`/`AlreadyPlain`/`TooLarge` 时不碰 `out`。
- **线程安全**：无静态可变状态、无全局锁，可多线程并发处理不同文件。
- **内存**：解码直接写进输出缓冲区，峰值 ≈ `in + out + 约 5 MB`（实测 37 MB→101 MB 的包，峰值 143 MB）。
## 5. 它到底改了什么

对照 Unity 源码，`rewrite` 只动这几处，其余字节原样透传：

| 字段 | 原值 | 新值 | 依据 |
|---|---|---|---|
| `Header.flags` 低 6 位 | `0x3` LZ4HC / `0x1` LZMA / `0x2` LZ4 | `0x0` | `ArchiveFlags::kArchiveCompressionTypeMask` |
| `StorageBlock.flags` | `0x3` / `0x1` / `0x41` | `0x0` | `ArchiveStorageCreator::BeginBlock()` |
| `StorageBlock.compressedSize` | `< uncompressedSize` | `= uncompressedSize` | `StoreChunk()` 压缩无效分支 |
| `compressedBlocksInfoSize` | 压缩后大小 | 见下方 `--blocksinfo` | `CreateAndWriteHeader()` |
| `Header.size` | — | `headerSize + blocksInfo + Σplain` | `GetHeaderSize / GetDataOffset` |

> **`--blocksinfo` 选项**：块压缩与 directoryInfo 压缩是**两件独立的事**。Unity 自己打
> `UncompressedAssetBundle` 时，只要 LZ4HC 能把 directoryInfo 压小，仍会以 LZ4HC 存它。
> 所以默认 `keep`（重新 LZ4HC 压 directoryInfo，与 Unity 产物一致，体积最小）；
> `raw` 是连 directoryInfo 也全明文的彻底模式。

无损性：块级解码，`md5(解码结果)` 与原始数据逐包一致。

## 6. 验证记录（Unity 2019.4.25f1 原生加载）

| 用例 | 结果 |
|---|---|
| 线上真实包 217 个（28 类资源，含 33 MB prefab、1024² ASTC 贴图、mp3、mat） | `GetAllAssetNames` + `LoadAllAssets` 的**类型/名字/纹理尺寸格式/音频时长声道采样率/组件数/shader** 与原包一致：`same=217 diff=0`（`keep` 与 `raw` 各测一遍） |
| Unity 自建 LZMA（solid、streamed）包 | 资产一致；`extract` 与 Python `lzma` 独立解码 md5 相同 |
| Unity 自建 ChunkBased(LZ4) 4 块包 | 资产一致 |
| 已是未压缩包 | 正确 `SKIP / already-uncompressed`，不重复处理 |
| 场景包（Streamed Scene） | `isStreamedSceneAssetBundle=True`、`GetAllScenePaths()` 正常 |

## 7. 脚本侧流程示例

```bash
# 1) 并行重写（每片一个进程），输出逐行追加到 result.tsv
find /data/update/261110 -type f -print0 \
  | xargs -0 -n1 -P8 -I{} sh -c 'printf "%s\t%s\n" "$1" "/out/$1"' _ {} > list.tsv
split -n l/8 list.tsv part.
for p in part.*; do ./abconv batch rewrite < "$p" >> result.tsv & done; wait

# 2) 只保留成功的，并删掉源文件（解压一个删一个）
awk -F'\t' '$1=="OK"{print $2}' result.tsv | xargs -d'\n' rm -f
```

在 Windows 上可直接把 `list.tsv` 生成后交给 `abconv batch`，路径写 UTF-8 即可。