# third_party/abconv

`tools/abconv.cpp` 用到的解码器，**原样拷贝**（未改一行代码）自 Unity **2019.4.25f1**
源码树 `F:\unitysource2019_x3`，用于解码 UnityFS 容器里的块压缩数据。

| 本目录文件 | Unity 源码树位置 | 用途 | 许可证 |
|---|---|---|---|
| `lz4.c/.h` | `External/Compression/lz4/src/` | LZ4 / LZ4HC **块解压**（`LZ4_decompress_safe`） | BSD 2-Clause |
| `lz4hc.c/.h` | `External/Compression/lz4/src/` | LZ4HC **块压缩**（`LZ4_compress_HC`），用于按 Unity 的方式重压 directoryInfo | BSD 2-Clause |
| `LzmaDec.c/.h` | `External/Compression/lzma/` | LZMA **解码**（`LzmaDecode`），用于默认（solid）压缩的包 | public domain (LZMA SDK) |
| `7zTypes.h` `Compiler.h` `Precomp.h` | `External/Compression/lzma/` | 上者的头文件依赖 | public domain (LZMA SDK) |

## 为什么直接拷贝而不是引入外部包

* 版本必须与产出这些 AB 的引擎**一致**：Unity 的块压缩用的是 LZ4 **block** 格式
  而不是 LZ4 frame，`lz4frame.c` 在这里没有用武之地；换成任何第三方 lz4 绑定都要重新
  对齐这一层语义。
* `LzmaDec.c` 只有解码，不含编码器，正好够用且体积小；引入完整 7-Zip SDK 会带进一堆
  与解码无关的源文件。
* 这些文件是 Unity 实际编译的那一份，字节级行为（尤其是 `LZ4_compress_HC` 的
  `kCompressionLevelMaximum`）与引擎写出的 directoryInfo 一致，便于做「产物与 Unity
  自身输出对齐」的比对。

## 维护注意

* **不要手工修改**这些文件；升级引擎时整目录替换，并同步更新上表的版本说明。
* 它们以 C 编译（CMake 中 `enable_language(C)`，Makefile 中 `$(CC)`），并且只对这几个
  文件关闭告警（`-w` / `/w`），因为第三方 C 代码在 `-Wextra` / `/W4` 下不干净。
* `lz4hc.c` 需要 `LZ4_HC_STATIC_LINKING_ONLY`（已在 `tools/abconv.cpp` 定义）才能拿到
  高级 API 与 `LZ4HC_CLEVEL_MAX`。

## 许可

LZ4 与 LZMA SDK 均为宽松许可（见上表），可随本仓库分发。原始许可证文本保留在各自
源码文件头部。Unity 自身的 `unity_license.json` 不随代码分发，此处只取第三方组件。