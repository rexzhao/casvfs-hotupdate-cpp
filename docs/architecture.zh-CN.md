# 架构

[English](architecture.md) | 简体中文

各部分是怎么实现的，以及哪些会随客户端运行时一起发出去。若与代码冲突，以代码为准；线格式细节见
[casvfs_patch_design.zh-CN.md](casvfs_patch_design.zh-CN.md)。

## 贯穿全部代码的三个取舍

- **库管机制，宿主管策略。** 库负责格式、加密、原子写入和 GC 的机制；「何时下载、下载哪些、准备好没有」是宿主的判断。按 tag 分包进游戏（只下 `core` 2 GB，其余边玩边下）是核心场景，库不该替宿主决定。
- **磁盘只有一个真值。** `current_manifest.bin`（`CMNF` fmt 13）是客户端唯一的版本持久化文件，与 CDN 发布的 `manifest/<32hex>.bin` 采用 **100% 相同的字节格式**。`casvfs_activate_target()` 将 patch 链作为内存覆盖层挂载；`casvfs_activate_target_persist()` 通过完全无密钥的分片合并把 `base + patches` 合成标准 `CMNF` fmt 13（强制校验 `BLAKE3 == target_manifest_blake3`，与服务端全量打包结果逐字节完全一致）并原子写回 `current_manifest.bin`（零 `current_patches.bin`）。密钥只在内存，订阅状态是宿主的。
- **文件选择。** `CompiledFilter` 统一下载和 GC 的文件匹配规则。宿主决定激活时机，GC 独立选择未解锁的密钥。

### 统一分片解码

打包器、运行时和检查接口共用一套紧凑解码器，统一校验路径、标签索引、块引用和长度。每条标签引用占 2 字节。打包器直接用已验证的明文判断分片能否复用，仅在需要继承旧文件时展开文件表。

返回独立 `FileEntry` 的接口会把标签索引展开为字符串。展开前先检查标签内存预算（`4 × 明文长度 + 64 KiB`）。大量重复长标签可能超过这一预算，运行时仍可用紧凑表示挂载。

## 模块

| 模块 | 实现文件 | 设计要点 |
| :--- | :--- | :--- |
| **FastCDC 分块** | `include/casvfs/fastcdc.hpp`, `src/fastcdc.cpp` | Gear Hash 滚动哈希、cut-point skipping、双掩码归一化（MaskS / MaskL）。只在打包侧使用，不进客户端库 |
| **智能压缩与回退** | `include/casvfs/codec.hpp`, `src/codec.cpp` | 先切块后压缩；压缩后不小于原体积则回退 `Raw`（`flags` bit0=0）。zstd 是唯一压缩格式，也是硬依赖——没有它读不了任何当前 pack |
| **分块加密** | `include/casvfs/crypto.hpp`, `src/crypto.cpp` | 零依赖 BLAKE3（标准 + Keyed）与 RFC 8439 ChaCha20-Poly1305。`K = derive_content_key(envelope_key)`，`nonce = BLAKE3_Keyed(salt, payload)[0..11]`，合成 nonce 随块一起存，`ChunkID = BLAKE3(密文)`。确定性：相同输入打两次包，字节完全一致 |
| **Sorted-CDC 分片信封清单** | `include/casvfs/manifest.hpp`, `src/manifest.cpp` | 全库仅保留 2 种线格式：`Manifest`（`CMNF` fmt 13，CDN `manifest/<32hex>.bin` 与客户端 `<store>/current_manifest.bin` 100% 逐字节统一）与 `PatchManifest`（`CPAT` fmt 4）。同一 `key_id` 下文件按 UTF-8 `virtual_path` 排序后使用固定参数（`min=128 / avg_mask=0x7F / max=512`）的 Sorted-CDC 确定性切分分片（`EnvelopeShard`）；未改动分片跨版本原样复用 `shard_version`、nonce 与密文，AAD 为 `shard:v<shard_version>:key<key_id>` + meta + `download_plan` 摘要（不绑下标）。全部不可变 CDN 对象（`pack/`、`manifest/`、`patch/`）统一内容寻址 `<32位小写hex>.bin`（BLAKE3 前 16 字节），`release/release_vNNNN.json` 是唯一带版本号的入口指针与 GC Root。默认 256 MiB 整卷冻结、未满尾卷 Copy-on-Append、老满卷按死块率局部 Compact。`download_plan` 采用 LEB128 varint 编码，`ChunkRef` 线上 9 B/块 |
| **文件 Tag 与按需下载** | `include/casvfs/vfs.hpp`, `src/vfs.cpp` | 打包侧 `TagResolver` / `--file-list`；运行期 `SyncFilter`（tag ∪ 单文件 ∪ 未解锁 `key_id`）按需同步，`is_file_ready` / `file_missing_bytes` / `list_files_by_tag` 纯内存查询。订阅状态属于宿主，库只接收过滤条件 |
| **分卷容器与索引** | `include/casvfs/volume_store.hpp`, `src/volume_store.cpp` | 256 MB 只追加分卷 `vol_XXXX.dat` + 44 B 定长帧头（`Magic 4B \| ChunkID 32B \| CompLen 4B \| CRC32 4B`）+ 内存索引。损坏尾帧自动截断重建，三段式崩溃安全提交。读路径的缓存句柄以 `shared_ptr` 持有、I/O 在锁外进行 |
| **流式 VFS 与 LRU** | `include/casvfs/vfs.hpp`, `include/casvfs/lru_cache.hpp`, `src/vfs.cpp` | `open / read_at / close`，线程安全字节预算 LRU 明文缓存（默认 32 MB），HTTP Range 区间合并计划，EOF 优雅截断，按需导出 `extract_to_file` |
| **分卷垃圾回收** | `src/volume_store.cpp`, `src/vfs.cpp` | Mark-Sweep-Compact。标活**逐信封/分片**判定：解开的按过滤条件，未解锁的默认整片保活，也可按密钥选择，认证失败的始终保护。`DeadRatio==100%` 先更新索引再删盘，`>35%` 搬迁存活块并限制单次整理卷数 |
| **无密钥分片 Patch 热修** | `include/casvfs/patch.hpp`, `src/patch.cpp` | `CPAT` fmt 4：覆盖全部 `key_id` 的统一分片差量补丁，**构建、Roll-up 与客户端合并落盘均完全无需任何密钥**、零解密、零重加密、零明文墓碑（删除仅体现为新分片不再包含该条目）。以 16 B 内容身份 `ShardKey16` 索引复用未改动分片，合并时强制校验 `BLAKE3 == target_manifest_blake3`，产出与服务端全量 `CMNF` fmt 13 **逐字节一致**的清单。读/合并在 `patch.cpp`，构建在 `patch_build.cpp` |
| **C ABI** | `include/casvfs/casvfs_c.h`, `src/casvfs_c.cpp` | 隐藏内部符号，只导出 `CASVFS_API` 入口（含 `casvfs_activate_target_persist`、4 参无密钥 `casvfs_target_manifest` 及 5 个外部落盘入口）。下载计划用不透明句柄 `casvfs_plan_t`：外部只要「哪一卷、哪些 Range」和「字节交回来」，切片与校验都在库内 |
| **CLI 工具链** | `tools/casvfs_cli.cpp` | `pack` / `make-patch` / `plan` / `sync` / `activate` / `dump` / `ls` / `gc` / `verify` / `retain` / `inspect` / `rebuild-index` / `diff-dedup` / `genkey` |
| **只读 Seed 层** | `VolumeStore` 的 `seed_dir`；C ABI `casvfs_create_with_seed` | 商店包内置的只读 store 挂在可写目录下面。已有块直接读不复制，优先挂载可写层清单，仅在它缺失时默认使用 Seed |
| **内容转换插件** | `include/casvfs/casvfs_transform.h`, `tools/transform_plugin.*` | 打包前把源文件交给 `--transform-dll` 指定的共享库（如 `casvfs_transform.dll` / `libcasvfs_transform.so`），由它决定存什么字节。不传该参数就原样打包，即使 CLI 同目录有插件也不会自动加载。转换什么内容属于具体项目，不进本仓库 |

### 开发版调用迁移

- C++ 打包统一设置 `PackOptions::input_dirs`，单目录用 `opts.input_dirs = {dir}`。CLI 的全量和增量打包均使用 `--out`。
- `build_pack` 只生成卷、清单和可选文件索引。`previous_manifests` 按传入顺序复用，最后一份作为基线。默认直接引用历史卷，启用 `append_to_tail` 才重写上一版尾卷。通过 `carry_locked_key` 选择沿用的锁定分片。可用 `source_digests` 和 `previous_digests` 传入两版文件的摘要，库仅比较非空值是否相等。
- 默认允许无标签文件，无标签和 `core` 的内容摘要不同。`tools/release.cpp` 中的 `run_ingest` 负责 CLI 的版本检查、补丁链、发布索引和 MD5 旁文件，并保留 CLI 的 `core` 默认值。
- `casvfs_mount_target` 只切换内存视图，`casvfs_persist_target` 只写入下次启动的清单。两者均允许所有分片锁定，已提供的密钥仍需通过认证。可用 `casvfs_target_visit_files` 在挂载前枚举可读文件，再按 FileId 选择。`casvfs_plan_select_none` 清空已有选择，包括排除标签和锁定密钥，之后可以重新添加选择器。
- `casvfs_run_gc` 改为接收 `casvfs_gc_options_t`。标签按原文匹配，排除标签单独传入。`select_files` 和 `select_locked_keys` 可分别表示空集。用 `keep_seed_copies` 保留仍被引用的 Seed 块和外部文件的可写副本，用 `keep_volume_copies` 保留已导出文件的卷副本。下载时可用 `casvfs_plan_set_storage` 选择只写卷或同时生成匹配的外部文件。
- 需要持久化下载结果时，显式调用并检查 `casvfs_plan_flush`。`casvfs_plan_destroy` 丢弃仍在缓冲区的数据，已刷盘的批次保留。
- 清单路径确定后，调用 `load_manifest_file(path, manifest)` 或 `load_release_snapshot(path, keys, snapshot, error)`。路径模板只参与文件定位，解析时不再传入。使用 `path_layout.hpp` 的 `*_rel_path` 和 `parse_*_rel_path` 生成、识别相对路径。
- CLI 增量缓存只读取 zstd 压缩的 MD5 文件。缺少可用缓存时，打包器会重新处理输入文件。

## 版本内 FileId

FileId 是目标 Manifest 中从 0 开始的 uint32 序号，UINT32_MAX 表示无效。计算时将前面所有分片的文件数加上分片内序号，锁定分片也占位。Patch 合并后按目标顺序重新计算起始序号，所以复用的分片可以整体移动。每个分片都必须携带文件数和有序路径摘要。引入 FileId 前生成的开发版清单及其相关补丁需要重新打包。

分片标志 0x40 表示携带文件数和有序路径摘要，0x20 表示省略路径。省略路径时保留外部落盘需要的安全扩展名。映射摘要覆盖版本号、各分片的密钥 ID、文件数及有序路径摘要。同版本只改文件内容时映射摘要可能不变，校验完整发布物仍使用 Manifest 哈希。缓存 ID 跨挂载使用时调用 `vfs.open(FileRef(id, &mapping))` 或 `casvfs_open_by_id_checked`。切换到不同映射会自动卸载外部路径索引。
分片含路径时，解码会按文件顺序重新计算路径摘要，摘要不一致则拒绝该分片。无路径模式在加载独立的 CFI1 索引时校验路径。

### 挂载和增量绑定

无路径挂载可以按 FileId 顺序逐分片解密、累计每个密钥的内容摘要并填充文件表。验证完成后才发布快照。仅按单个 FileId 查询下载计划时，按目标分片范围定位并缓存该分片。密钥变化、目标变化或切换到其他分片时重新验证。完整激活和标签计划只能复用完整的解密缓存。

常规块定位记录占 8 字节，分别使用 28 位段内偏移、22 位存储长度、12 位分段编号和两个状态位。每段覆盖一个卷中的 256 MiB。超大记录或段号耗尽时使用溢出表。缺失块槽先保存存储长度，下载完成后改存最高位置位的定位下标。GC 移动或回收块后仍可通过同一槽重新绑定。

`casvfs_set_cache_capacity` 立即执行新的明文缓存预算，传 0 可以禁用缓存。创建引擎时传 0 仍选择默认的 32 MiB。`casvfs_clear_read_cache` 清空明文缓存并保留预算。`casvfs_trim_memory` 还会释放空闲映射，并在 Android 28+ 和 glibc 上请求进程分配器归还空闲内存页，适用于低内存通知。目标缓存单独通过 `casvfs_target_release_cache` 释放。

## 外部文件、GC 与恢复

批量更新中，已完成重命名的文件即使后续文件失败也会保留。直接绑定只推进连续的外部文件版本计数。
若其他目标已写入文件，查询外部路径或运行 GC 时会重新扫描，即使所有卷块都已就绪。
GC 在目录扫描失败时停止回收。若存在可写层的外部文件，GC 先同步其目录再回收卷数据，避免重命名后未能持久化就丢掉最后一份副本。清理孤立的 `.auth.bin` 时保留仍有数据或分段下载的条目。

`scrub_store` 校验可写卷和当前可解锁的外部文件。外部文件无法读取或无法删除时，
引擎在本次进程内隔离该副本，使相关旧句柄失效，并保留其他文件及可用的卷或 Seed 副本。
释放占用后重新运行 `scrub`。若当前清单本身无法加载，仍会撤销文件表。

增量索引打开失败时回滚本批追加的卷数据，允许重试。一旦可能写入索引但无法确认同步成功，
保留引用的数据并阻止继续写入，直到重建索引或重启恢复。恢复时校验增量并扫描卷尾，
先同步恢复的数据，再发布索引。

## 移动端读取与 Android Seed

`VfsConfig::reads` 和 C 接口 `casvfs_create_with_options` 可选 `Auto`、`Pread`、`Mmap`。
`Auto` 在 Android 和 iOS 启用只读映射，Linux 可显式选择 `Mmap`，Windows 继续用 `ReadFile`。
映射用于只读 Seed 卷和已封卷的明文 Raw 直读，活动卷仍按偏移读取。压缩、加密和严格校验流程保持原有语义。
默认每个引擎使用 16 MiB 窗口，映射缓存上限 64 MiB，按系统页大小对齐。该上限指映射地址范围，实际驻留内存由访问模式和系统回收决定。
映射失败或所有窗口都在使用时回退到按偏移读取。运行期间请保持 Seed 不变，避免外部截断映射中的卷。

在 Unity 中把 `local_index.bin`、`vol_*.dat` 和可选的 `current_manifest.bin` 放在
`Assets/StreamingAssets/seed/` 下。在 Unity 主线程调用下方示例，`keys` 为初始密钥数组，明文包可省略。
传入相对目录 `seed`，不要传 `Application.streamingAssetsPath` 返回的 URL。

使用 `sync --prepare-seed` 制作预排序的只读目录。可通过 C++ 的 `VfsConfig::mount_mode`、C 的 `casvfs_create_with_mount_mode` 或 Unity 的 `ReadOptions.Mount` 选择挂载模式。三种模式都同步返回，建议创建时一次传入已知密钥。

`casvfs_read_options_t` 增加了 `seed_chunks_only`，启用后即使可写层没有清单也不会自动挂载 Seed。用 `casvfs_target_from_seed` 取得目标，`casvfs_seed_binding_changed` 查询已有绑定是否变化。持久化操作跳过清单写入时，已有绑定保持不变。C 和 Unity 调用方需与本次开发版一起重新编译。

- `Balanced`（默认）在无路径表时按顺序绑定文件，同时用一个工作线程解密后续分片并计算各密钥的摘要。队列最多 8 个分片，总明文预算 2 MiB，另计正在处理的分片和解码开销。只有一个可读分片或单个可读分片超过预算时使用串行路径。
- `Parallel` 还会并行加载索引和清单，峰值内存较高。
- `Serial` 全程在调用线程执行，适合峰值内存受限的设备。

```csharp
#if UNITY_ANDROID && !UNITY_EDITOR
var engine = Native.CreateWithAndroidSeed(
    UnityEngine.Application.persistentDataPath + "/casvfs", "seed",
    0, UIntPtr.Zero, new Native.ReadOptions { Mount = Native.MountMode.Parallel }, keys);
#endif
```

Unity 2019.4 至 2022.1 调用 `CreateWithAndroidSeed` 时，需将 [CasVfsBridge.java](../examples/unity_csharp/Plugins/Android/CasVfsBridge.java)
放入 `Assets/Plugins/Android/`，并使用配套的 `libcasvfs.so`。开启混淆时需保留 `-keep class com.casvfs.unity.CasVfsBridge { *; }`。
Unity 2022.2 及以上可直接获取 Java VM。两种方式都通过 `AssetManager` 直接读取 APK，无需解包。

建议在 Android 构建中为 `dat` 配置 `noCompress`。未压缩的 APK 条目按文件描述符、起始偏移和长度读取，
ZIP 压缩条目经 `AAsset_seek64` 和 `AAsset_read` 读取，随机访问可能需要重复解压。这个设置独立于块级 zstd。
需要真实文件路径时调用 `ensure_external`，由引擎在可写目录生成文件。已解包的 Seed 仍使用普通目录接口。
Unity 的 `CasVfsStream.Read(byte[], offset, count)` 仅在同步读取期间固定调用方数组。
已有原生缓冲区可用 `Read(IntPtr dst, int count)`，调用方需确保从 `dst` 开始至少有 `count` 字节可写，
并在同步调用结束前保持有效。`ReadAt(long position, IntPtr dst, int count)` 按文件绝对偏移读取，保持 `Position` 不变。
两者均返回实际字节数，读到 EOF 时返回 0。

如需直接写入 `NativeArray<byte>`，另引入 `CasVfsNativeArrayExtensions.cs`，仅扩展所在程序集需开启
**Allow unsafe code**。先完成使用该数组的 Job，再通过 `CasVfsStream` 调用 `Read(buffer, offset, count)`
或 `ReadAt(position, buffer, offset, count)`。`offset` 是目标数组内的字节偏移。[使用示例](../examples/README.md#unity_csharp--pinvoke-and-a-stream)

## 库的分层

| target | 内容 | 谁用 |
| :--- | :--- | :--- |
| `casvfs_shared` | 运行时：`crypto` `codec` `manifest` `patch`(读+应用) `volume_store` `external_store` `vfs` `casvfs_c` | 游戏客户端（Android `.so`、iOS、桌面 DLL） |
| `casvfs_static` | 以上 + `fastcdc` `ingest` `patch_build` | CLI、测试、打包机 |

客户端不打包，所以 chunker 和整条 ingest 管线不进 `.so`。构建产物验证过：运行时 `.so` 只导出 `CASVFS_API` 声明的入口，零个离线符号。
