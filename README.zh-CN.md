# casvfs — FastCDC + CAS 游戏热更新只读虚拟文件系统（跨平台 C++17）

[English](README.md) | 简体中文

把一份游戏资源树切成内容寻址的块、加密、分发，客户端按需下载并当作只读文件系统读取。

设计上的三个取舍，贯穿全部代码：

- **库管机制，宿主管策略。** 库负责格式、加密、原子写入和 GC 的机制；「何时下载、下载哪些、准备好没有」是宿主的判断。按 tag 分包进游戏（只下 `core` 2 GB，其余边玩边下）是核心场景，库不该替宿主决定。
- **磁盘只有一个真值。** `current_manifest.bin`（`CMNF` fmt 13）是客户端唯一的版本持久化文件，与 CDN 发布的 `manifest/<32hex>.bin` 采用 **100% 相同的字节格式**。`casvfs_activate_target()` 将 patch 链作为内存覆盖层挂载；`casvfs_activate_target_persist()` 通过完全无密钥的分片合并把 `base + patches` 合成标准 `CMNF` fmt 13（强制校验 `BLAKE3 == target_manifest_blake3`，与服务端全量打包结果逐字节完全一致）并原子写回 `current_manifest.bin`（零 `current_patches.bin`）。密钥只在内存，订阅状态是宿主的。
- **改一处的过滤条件只有一处实现。** `CompiledFilter` 统一 plan / activate / gc 的判定；三份拷贝意味着修一处另两处仍错。

## 核心架构

| 模块 | 实现文件 | 设计要点 |
| :--- | :--- | :--- |
| **FastCDC 分块** | `include/casvfs/fastcdc.hpp`, `src/fastcdc.cpp` | Gear Hash 滚动哈希、cut-point skipping、双掩码归一化（MaskS / MaskL）。只在打包侧使用，不进客户端库 |
| **智能压缩与回退** | `include/casvfs/codec.hpp`, `src/codec.cpp` | 先切块后压缩；压缩后不小于原体积则回退 `Raw`（`flags` bit0=0）。zstd 是唯一压缩格式，也是硬依赖——没有它读不了任何当前 pack |
| **分块加密** | `include/casvfs/crypto.hpp`, `src/crypto.cpp` | 零依赖 BLAKE3（标准 + Keyed）与 RFC 8439 ChaCha20-Poly1305。`K = derive_content_key(envelope_key)`，`nonce = BLAKE3_Keyed(salt, payload)[0..11]`，合成 nonce 随块一起存，`ChunkID = BLAKE3(密文)`。确定性：相同输入打两次包，字节完全一致 |
| **Sorted-CDC 分片信封清单** | `include/casvfs/manifest.hpp`, `src/manifest.cpp` | 全库仅保留 2 种线格式：`Manifest`（`CMNF` fmt 13，CDN `manifest/<32hex>.bin` 与客户端 `<store>/current_manifest.bin` 100% 逐字节统一）与 `PatchManifest`（`CPAT` fmt 4）。同一 `key_id` 下文件按 UTF-8 `virtual_path` 排序后使用固定参数（`min=128 / avg_mask=0x7F / max=512`）的 Sorted-CDC 确定性切分分片（`EnvelopeShard`）；未改动分片跨版本原样复用 `shard_version`、nonce 与密文，AAD 为 `shard:v<shard_version>:key<key_id>` + meta + `download_plan` 摘要（不绑下标）。全部不可变 CDN 对象（`pack/`、`manifest/`、`patch/`）统一内容寻址 `<32位小写hex>.bin`（BLAKE3 前 16 字节），`release/release_vNNNN.json` 是唯一带版本号的入口指针与 GC Root。默认 256 MiB 整卷冻结、未满尾卷 Copy-on-Append、老满卷按死块率局部 Compact。`download_plan` 采用 LEB128 varint 编码，`ChunkRef` 线上 9 B/块 |
| **文件 Tag 与按需下载** | `include/casvfs/vfs.hpp`, `src/vfs.cpp` | 打包侧 `TagResolver` / `--file-list`；运行期 `SyncFilter`（tag ∪ 单文件 ∪ 未解锁 `key_id`）按需同步，`is_file_ready` / `file_missing_bytes` / `list_files_by_tag` 纯内存查询。订阅状态属于宿主，库只接收过滤条件 |
| **分卷容器与索引** | `include/casvfs/volume_store.hpp`, `src/volume_store.cpp` | 256 MB 只追加分卷 `vol_XXXX.dat` + 44 B 定长帧头（`Magic 4B \| ChunkID 32B \| CompLen 4B \| CRC32 4B`）+ 内存索引。损坏尾帧自动截断重建，三段式崩溃安全提交。读路径的缓存句柄以 `shared_ptr` 持有、I/O 在锁外进行 |
| **流式 VFS 与 LRU** | `include/casvfs/vfs.hpp`, `include/casvfs/lru_cache.hpp`, `src/vfs.cpp` | `open / read_at / close`，线程安全字节预算 LRU 明文缓存（默认 32 MB），HTTP Range 区间合并计划，EOF 优雅截断，按需导出 `extract_to_file` |
| **分卷垃圾回收** | `src/volume_store.cpp`, `src/vfs.cpp` | Mark-Sweep-Compact。标活**逐信封/分片**判定：解开的按过滤条件，未解锁或认证失败的整片保活（只限该片，不连累其他）。`DeadRatio==100%` 先更新索引再删盘，`>35%` 搬迁存活块并限制单次整理卷数 |
| **无密钥分片 Patch 热修** | `include/casvfs/patch.hpp`, `src/patch.cpp` | `CPAT` fmt 4：覆盖全部 `key_id` 的统一分片差量补丁，**构建、Roll-up 与客户端合并落盘均完全无需任何密钥**、零解密、零重加密、零明文墓碑（删除仅体现为新分片不再包含该条目）。以 16 B 内容身份 `ShardKey16` 索引复用未改动分片，合并时强制校验 `BLAKE3 == target_manifest_blake3`，产出与服务端全量 `CMNF` fmt 13 **逐字节一致**的清单。读/合并在 `patch.cpp`，构建在 `patch_build.cpp` |
| **C ABI** | `include/casvfs/casvfs_c.h`, `src/casvfs_c.cpp` | 隐藏内部符号，只导出 49 个 `CASVFS_API` 入口（含 `casvfs_activate_target_persist` 与 4 参无密钥 `casvfs_target_manifest`）。下载计划用不透明句柄 `casvfs_plan_t`：外部只要「哪一卷、哪些 Range」和「字节交回来」，切片与校验都在库内 |
| **CLI 工具链** | `tools/casvfs_cli.cpp` | `pack` / `make-patch` / `plan` / `sync` / `activate` / `dump` / `ls` / `gc` / `verify` / `retain` / `inspect` / `rebuild-index` / `diff-dedup` / `genkey` |
| **只读 Seed 层** | `VolumeStore` 的 `seed_dir`；C ABI `casvfs_create_with_seed` | 商店包内置的只读 store 挂在可写目录下面。已有块直接读不复制，商店大包版本更高时自动接管挂载，`gc` 回收被它取代的热更残留 |
| **内容转换插件** | `include/casvfs/casvfs_transform.h`, `tools/transform_plugin.*` | 打包前把源文件交给一个运行时加载的共享库（CLI 同目录的 `casvfs_transform.dll` / `libcasvfs_transform.so`），由它决定存什么字节。没有这个库就原样打包。转换什么内容属于具体项目，不进本仓库 |

## 库的分层

| target | 内容 | 谁用 |
| :--- | :--- | :--- |
| `casvfs_shared` | 运行时：`crypto` `codec` `manifest` `patch`(读+应用) `volume_store` `vfs` `casvfs_c` | 游戏客户端（Android `.so`、iOS、桌面 DLL） |
| `casvfs_static` | 以上 + `fastcdc` `ingest` `patch_build` | CLI、测试、打包机 |

客户端不打包，所以 chunker 和整条 ingest 管线不进 `.so`。构建产物验证过：运行时 `.so` 只导出 `CASVFS_API` 声明的那 49 个入口，零个离线符号。

## 构建

项目提供 `Makefile`（免 CMake，只做本机构建）、`CMakeLists.txt`（全平台）和 `scripts/build_all.py`（统一入口）。

### 本机快速构建

```bash
make all && make test                  # 产物：build/make/
ZSTD_DIR=$HOME/zstd-dev/pfx make all   # zstd 装在非标准前缀时
```

### 各平台

```bash
./scripts/build_linux.sh              # libcasvfs.so / libcasvfs.a / casvfs_cli
scripts\build_windows.bat             # casvfs.dll / casvfs.lib / casvfs_cli.exe（MSVC）
./scripts/build_android.sh            # jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libcasvfs.so
./scripts/build_macos.sh              # Universal arm64 + x86_64 .dylib
./scripts/build_ios.sh                # casvfs.xcframework

python3 scripts/build_all.py --target linux      # 或直接用它，--target 可为
                                                 # linux / android / windows / macos / ios
```

Android 需要 NDK（`--ndk <path>` 或 `ANDROID_NDK_HOME`）。产物落在 `dist/`。

### 依赖 zstd

zstd 是硬依赖，不是选项：它是线上唯一的压缩格式，缺了它构建直接报错而不是静默降级。

```bash
apt install libzstd-dev && ./scripts/build_linux.sh   # 或
pacman -S mingw-w64-ucrt-x86_64-zstd
```

MSVC 用 `third_party/msvc-zstd` 里预编译的静态库，不必另装。

## 快速上手

```bash
CLI=./build/make/casvfs_cli

# 1. 密钥。生产环境应使用 CSPRNG；genkey 是确定性的，方便测试与复现
SALT=$($CLI genkey "ProdGlobalSalt_v1")
PUB=$($CLI genkey "PublicEnvelopeKey_0")

# 2. 打包首个版本（默认 256 MiB 整卷冻结，可选 --max-pack-size、--meta-dir 隔离 CI 元数据；纯追加零覆盖）
$CLI pack --in ./assets_v100 --out ./cdn --meta-dir ./meta --version 100 \
          --salt "$SALT" --key "0:$PUB"
# ./cdn:  manifest/<32hex>.bin (CMNF fmt 13，含全部 key_id 的 Sorted-CDC 分片)
#         + pack/<32hex>.bin（达阈值即冻结，未满作为尾卷）
# ./meta: release/release_v0100.json（唯一版本入口 + GC Root，含 manifest 与 upload_files）
#         + build/build_v0100.conf + md5/manifest_v0100.md5.zst

# 2b. 增量发布：自动复用已冻结满卷、尾卷 Copy-on-Append，并对高死块老满卷局部 Compact
$CLI pack --in ./assets_v101 --out ./cdn --meta-dir ./meta --version 101 \
          --prev-manifest 100 --salt "$SALT" --key "0:$PUB"
# ./cdn:  manifest/<32hex>.bin + 新内容哈希 pack/<32hex>.bin + patch/<32hex>.bin（CPAT fmt 4 无密钥分片补丁）
# ./meta: release/release_v0101.json（记录 manifest/patches/rollup_patches 的完整 blake3 与 upload_files）
# 不想生成补丁就加 --no-patch；客户端则改为下载整份清单

# 3. 客户端：看缺什么 → 下载 → 检查 → 挂载（--manifest 可直接传版本号，通过 release_vNNNN.json 解析）
$CLI plan     --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --key "0:$PUB"
# 只取部分内容：--tag 要什么，--exclude-tag 不要什么（各自可重复）
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 \
              --tag main --exclude-tag starter --key "0:$PUB"
$CLI plan     --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta      # missing_chunks == 0
$CLI activate --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta --key "0:$PUB"

# 3b. 商店包内置只读底包：从 --seed 目录直接读，不复制、不重下
$CLI plan     --store ./storage --seed ./seed_store --manifest 100 --cdn ./cdn --meta-dir ./meta
$CLI sync     --store ./storage --seed ./seed_store --cdn ./cdn --meta-dir ./meta \
              --manifest 100 --key "0:$PUB"

# 4. 读取。密钥每次都要给：它只在内存里，进程退出即消失
$CLI ls   --store ./store --key "0:$PUB"
$CLI dump --store ./store --file ab/scene_01.ab --out ./scene_01.ab --key "0:$PUB"
```

`sync` 只下载，`activate` 只挂载——两个动作刻意分开，因为「何时算准备好」是宿主的判断。

**密钥不落盘**，所以每个需要读文件内容的命令都要重新传 `--key`。挂载记录的是「这个版本被选定了」，不是「这个进程以后都能读到明文」。宿主在自己的生命周期里持有密钥并每次下发——这也是为什么库不提供 `add-key` 命令：没有持久化，命令本身就没有意义。

> **安全边界（威胁模型）**：本库仅使用对称密钥（ChaCha20-Poly1305）与 BLAKE3，**不包含非对称发布者签名**。`key_id = 0` 是公开基线密钥，任何持有它的镜像/中间人都能构造 AEAD 与 `chunk_id` 校验均通过的伪造清单与块。生产环境必须由宿主通过可信通道（如受 TLS / 服务端签名保护的接口）获取 `release_vNNNN.json`，在将 manifest / patch 交给引擎前用 `casvfs_blake3()` 校验 `manifest.blake3` 与 `patches[].blake3`（或对文件做外层非对称验签）。另外，`activate_target` 刻意不强制版本号单调递增以支持线上紧急回滚，防降级（anti-rollback）由宿主自行判断。
>
> **运维提醒**：生产打包时请通过 `--config` 搭配 `env:` / `file:` 传递 `--key` 与 `--salt`，避免明文密钥出现在命令行历史或进程列表中；打包器会跟随输入目录中的符号链接（方便构建流水线拼装资源树），因此 `--in` 目录应为受控输入。

### 只装核心资源，其余边玩边下

```bash
$CLI sync     --store ./store --cdn ./cdn --manifest ./cdn/m.bin --tag core --key "0:$PUB"
$CLI activate --store ./store --manifest ./cdn/m.bin --tag core --key "0:$PUB"
# 之后按需补：
$CLI sync     --store ./store --cdn ./cdn --manifest ./cdn/m.bin --tag chapter_2 --key "0:$PUB"
```

缺块的文件不会消失：能按名字打开，`read_at` 返回错误而不是零值，靠 `is_file_ready` / `file_missing_bytes` 驱动补下载。

### 预下载一个还没开放的活动

```bash
# 没有活动密钥也能下载——块本来就是密文
$CLI plan --store ./store --manifest ./cdn/m.bin --locked-key-id 20101
$CLI sync --store ./store --cdn ./cdn --manifest ./cdn/m.bin --locked-key-id 20101 --key "0:$PUB"

# 活动开始时下发 32 B 密钥，文件立刻可读，零下载
```

### 热修

```bash
$CLI make-patch --from ./cdn/manifest/<hash_v100>.bin --to ./cdn/manifest/<hash_v101>.bin \
                --out ./cdn --patch 1
# 无需任何密钥！产物：./cdn/patch/<32hex>.bin（内容寻址 CPAT fmt 4，覆盖全部 key_id）
$CLI sync --store ./store --cdn ./cdn \
          --patch ./cdn/patch/<32hex>.bin --key "0:$PUB"
# patch 是覆盖层，直接生效，不需要 activate；重启即消失（或用 casvfs_activate_target_persist 持久化）
```

## C ABI

读取：

```c
casvfs_engine_t* e = casvfs_create(store_dir, max_volume_bytes, cache_bytes);
casvfs_add_key(e, 0, public_key32);
casvfs_target_t* t = casvfs_target_create(manifest_bytes, manifest_len);
casvfs_activate_target(e, t);
casvfs_target_destroy(t);

casvfs_file_t* h = casvfs_open(e, "ab/scene_01.ab");
casvfs_read_at(e, h, offset, buf, len);
casvfs_close(h);
```

下载 —— 先组装一个 target，再对它做计划：

```c
casvfs_target_t* t = casvfs_target_create(manifest_bytes, manifest_len); /* CMNF fmt 13（CDN 或本地同构） */
casvfs_target_add_patch(t, p100_101, len1);                              /* 可选：串上全 key_id 无密钥热修（CPAT fmt 4） */
casvfs_target_add_patch(t, p101_102, len2);                              /* v100 -> v101 -> v102 */

casvfs_begin_update_session(e);                                          /* 进入更新会话（加载索引，支持嵌套） */
casvfs_plan_t* plan = casvfs_plan_create(e, t);
casvfs_plan_add_tag(plan, "core");                                       /* 可选：按 tag 收窄 */
casvfs_plan_build(plan, &n, NULL);                                       /* 复用 target 内的索引缓存，高频按需规划极快 */

for (size_t i = 0; i < n; ++i) {
    const char* pack_hash; uint64_t start, end;
    casvfs_plan_get_range(plan, i, &pack_hash, &start, &end);

    uint8_t* buf; size_t len;
    /* pack_hash: 32 位小写 hex，标识「内容哈希为它」的那个分卷。
       引擎不返回路径：分卷放哪里是打包侧与宿主共享的目录约定，
       按同一份模板拼即可（默认 `pack/<pack_hash>.bin`）。
       指针只读，生命周期同 plan。 */
    http_get_range(pack_url(pack_hash), start, end, &buf, &len);         /* 宿主的 HTTP */

    casvfs_plan_commit_range(e, plan, i, buf, len);                      /* 切片 + BLAKE3 + 落盘 */
}
casvfs_plan_flush(e, plan);                                              /* 检查最后一批是否落盘成功 */
casvfs_plan_destroy(plan);
casvfs_end_update_session(e);                                            /* 退出会话：同步绑定并卸载索引回低内存态 */

/* 方式 A：内存覆盖层激活（casvfs_mounted_version() 返回 tip，重启后回到原持久化基线） */
casvfs_activate_target(e, t);
/* 方式 B：无密钥合并补丁并原子落盘为标准 CMNF fmt 13（与 CDN manifest/<hash>.bin 逐字节一致、
   BLAKE3 严格相等；即使未持有活动信封 key_id 也能无损完成其增删改并由 GC 回收旧块）。 */
casvfs_activate_target_persist(e, t);
casvfs_target_destroy(t);                                                /* 销毁 target 同时释放其规划缓存 */
```

串一条链的价值在于**计划只覆盖链的末端**：patch1 改过、patch2 又改的文件只按 v102 的块下载；patch1 加了、patch2 删了的文件一块都不下。分两次下载会重复取这些中间版本。

`commit_range` 要求缓冲区**正好**是 `end - start + 1` 字节（截断的响应会被拒绝，而不是切出错位的块），校验失败返回 `CASVFS_ERR_CRYPTO`，重下该 Range 即可。

下载按 32 MiB 攒批落盘（`CASVFS_PLAN_FLUSH_BYTES`，可用 `-D` 覆盖）——实测比每 Range 提交省 11%，代价是崩溃时最多重下这么多。

`casvfs_begin_update_session` 与 `casvfs_end_update_session` **必须严格配对**（建议放在 `finally` 或 RAII 封装中；C++ 请使用 `CasVfs::UpdateSessionGuard`）。若漏调一次 `end`，本地索引会常驻内存，且后续 `casvfs_run_gc` 会持续返回 `CASVFS_ERR_BUSY`。

每个失败的入口都会记录原因：`casvfs_last_error()` 返回描述「刚这次调用」的线程局部字符串，成功时为空串。错误码刻意做得粗（`CASVFS_ERR_CORRUPT` 同时覆盖卷截断、补丁断链与跨分片重名），所以失败时请把这个字符串打进日志——它决定了一份报告是能查还是只有一个 `-5`。它只用于诊断：判断逻辑请switch错误码，不要解析文案。

完整入口见 [`include/casvfs/casvfs_c.h`](include/casvfs/casvfs_c.h)。字符串参数是 UTF-8 `char*`；`.NET Standard 2.0` 没有 `UnmanagedType.LPUTF8Str`，绑定时按 `byte[]` 传。

## 示例

| 示例 | 演示什么 |
| :--- | :--- |
| [`examples/minimal_c/`](examples/minimal_c/main.c) | 纯 C 的完整往返：规划、拉 Range、持久化、读回文件。只需要替换那个 HTTP 函数 |
| [`examples/unity_csharp/`](examples/unity_csharp/CasVfsNative.cs) | P/Invoke 声明，外加一个只读 `System.IO.Stream`，可直接喂给 `AssetBundle.LoadFromStream` |

## 文档

| 文档 | 内容 |
| :--- | :--- |
| [`docs/casvfs_cli.md`](docs/casvfs_cli.md) | 命令参考：每个选项、配置文件的写法、典型流程、发布运维 |
| [`docs/casvfs_patch_design.md`](docs/casvfs_patch_design.md) | Patch 与 Manifest 的线格式、AAD 绑定了什么以及为什么、库/宿主职责划分、GC 规则 |

## 测试

```bash
make test                              # 97 个用例 + assert-test
CASVFS_CLI_BIN=... make test           # 让 CLI 用例也跑起来
cmake --build build/msvc-zstd          # MSVC 侧：95 个用例（2 个需要 CLI 二进制）+ ctest 3/3
./build/make/casvfs_durability_tests   # POSIX 崩溃恢复（Linux/Android only）
```

Android `.so` 目前没有 dotnet 集成测试；iOS 与 Android 只验证构建产物与符号表。