# casvfs — FastCDC + CAS 游戏热更新只读虚拟文件系统（跨平台 C++17）

[English](README.md) | 简体中文

把一份游戏资源树切成内容寻址的块、加密、分发，客户端按需下载并当作只读文件系统读取。

## 它解决什么

一款游戏带着一棵很大的资源树，每周都要改。每次整包重下太多；按文件做差量又太细——bundle 里
改一个字节整个文件就作废，改一个文件又会把它周围的文件一起拖下水。casvfs 的做法是把每个文件切成
内容寻址的块：一次发版只发别人还没有的那些块，客户端把它们攒进一个只追加的 store，当只读文件系统读。

```
   打包机                          CDN                                  客户端
   ──────                          ───                                  ──────
   pack --in ./assets     →   pack/<32hex>.bin      ──── HTTP Range ───→  plan   （还缺什么）
    （FastCDC + zstd +         manifest/<32hex>.bin                        sync   （拉取并落盘）
      ChaCha20-Poly1305）      patch/<32hex>.bin                           activate（挂载只读）
                              release/release_vNNNN.json

   每个对象的文件名就是它自己的哈希，所以已发布的文件永不变化，CDN 边缘缓存永远不需要刷新。
   release_vNNNN.json 是唯一带版本号的指针，也是回收时唯一的根。
```

由此得到的四条性质，也是它相对于 zip 或按文件清单的意义：

- **块跨版本共享。** 40 GB 的树每周改 2%，发出去的是几 MB 而不是几个 GB——本仓库里的包实测复用率 98%。
- **文件按需读取。** 只有客户端要的块会被下载，所以「先给核心资源，第 3 章边玩边下」是一个过滤条件，
  不是打包器的另一个分支。
- **补丁不需要密钥。** 构建、发布、应用热修都不碰密钥：差量只是把加密分片搬个位置，不打开它们，
  所以打包机不必持有游戏的密钥。
- **回收集是确定的。** 它走 `release/*.json`，不看 mtime 也不看时钟，同一个目录每次给出同样的答案。

## 三十秒

```bash
make all

CLI=./build/make/casvfs_cli
SALT=$($CLI genkey "my-salt")            # 一条内容线一个，永不改变
KEY=$($CLI genkey "my-envelope-key")     # 32 字节；客户端持有，打包机不必

# 发布一个版本：写出 CDN 对象和版本入口，并为上一版生成补丁
$CLI pack --in ./assets --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$KEY"

# 客户端：规划、下载、挂载、读取
$CLI plan     --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --key "0:$KEY"
$CLI activate --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta --key "0:$KEY"
$CLI ls       --store ./store --key "0:$KEY"
```

模块、格式与分层见 [docs/architecture.zh-CN.md](docs/architecture.zh-CN.md)；命令参考见
[docs/casvfs_cli.zh-CN.md](docs/casvfs_cli.zh-CN.md)。

## 构建

项目提供 `Makefile`（免 CMake，只做本机构建）、`CMakeLists.txt`（全平台）和 `scripts/build_all.py`（统一入口）。

### 本机快速构建

```bash
make all && make test                  # 产物：build/make/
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

### 依赖 zstd，但已内置

zstd 是硬依赖，不是选项：它是线上唯一的压缩格式，缺了它构建直接报错而不是静默降级。而且它始终来自
`third_party/zstd` —— 官方单文件合并版 zstd v1.5.7 —— 所以**什么都不用装**：

```bash
./scripts/build_linux.sh     # 不需要 apt/pacman 那一步
```

客户端运行时链 `zstddeclib.c`（只有解压器），离线侧链 `zstd.c`（完整）。所以发出去的
`.so`/`.dll` 里不含任何它可以调用的编码器。

刻意不提供「链接系统 libzstd」的选项。曾经有过，而它每一条路径都是一种出错方式：CMake package
有时有的发行版有、有的没有，于是导出的 target 可能指向消费方解析不了的 imported target；
`find_library` 回退只能链裸库名，又无法把所在目录带过去而不把构建机的绝对路径烘进一个本该可重定位的
包；而 MSVC 构建一旦解析到 MinGW 的前缀，就会死在 `vcruntime.h` 里，报错读起来像是库的 bug。内置
把这三条一并去掉，且发出去的库里的 zstd 恰好就是被测过的那个。

内置的那份是 BSD-3-Clause，声明在 `third_party/zstd/LICENSE`。`cmake --install` 会把它放到
`share/licenses/casvfs/`，`scripts/build_all.py` 对它产出的每个 `dist/<target>/` 做同样的事。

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
# ./meta: release/release_v0100.json（唯一版本入口 + GC Root，含 manifest 与补丁/累积补丁路线）
#         + md5/manifest_v0100.md5.zst

# 2b. 增量发布：自动发现本通道历史版本，复用已冻结满卷、尾卷 Copy-on-Append，并对高死块老满卷局部 Compact
$CLI pack --in ./assets_v101 --out ./cdn --meta-dir ./meta --version 101 \
          --salt "$SALT" --key "0:$PUB"
# ./cdn:  manifest/<32hex>.bin + 新内容哈希 pack/<32hex>.bin + patch/<32hex>.bin（CPAT fmt 4 无密钥分片补丁）
# ./meta: release/release_v0101.json（纯内容契约：manifest、patches、rollup_patches）
#         + md5/manifest_v0101.md5.zst；要上传哪些对象由 pack 自己打印
# 不想生成补丁就加 --no-patch；客户端则改为下载整份清单

# 2c. 多通道共享 CAS 池（如 Android 与 iOS 共享同一个 --out ./cdn）：
#     可重复 --in 按顺序叠加目录（后者覆盖前者）；--channel 仅隔离 release/<ch>/、build/<ch>/、
#     md5/<ch>/，而 pack/、manifest/、patch/ 全局共享并自动跨通道零拷贝去重。
$CLI pack --channel android --in ./assets/common --in ./assets/android \
          --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
$CLI pack --channel ios     --in ./assets/common --in ./assets/ios \
          --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
# iOS 对 ./assets/common 中的资源 100% 零拷贝复用 Android 的分卷，零重复上传。
# verify/plan/sync/activate 解析版本号时支持 --channel；retain 始终全局联合扫描所有通道，保护共享分卷。
$CLI verify --cdn ./cdn --meta-dir ./meta --channel ios --manifest 100
$CLI retain --cdn ./cdn --meta-dir ./meta --verify-hash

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

[`pack` 支持独立关闭加密和压缩](docs/casvfs_cli.zh-CN.md#31-pack--打一个版本)。使用 `--encryption none` 可无密钥读取，追加 `--compression none` 可直接读取原样资源块。

**密钥不落盘**，所以每个需要读加密文件内容的命令都要重新传 `--key`。挂载记录的是「这个版本被选定了」，不是「这个进程以后都能读到明文」。宿主在自己的生命周期里持有密钥并每次下发——这也是为什么库不提供 `add-key` 命令：没有持久化，命令本身就没有意义。

> **安全边界（威胁模型）**：本库仅使用对称密钥（ChaCha20-Poly1305）与 BLAKE3，**不包含非对称发布者签名**。`key_id = 0` 是公开基线密钥，任何持有它的镜像/中间人都能构造 AEAD 与 `chunk_id` 校验均通过的伪造清单与块。生产环境必须由宿主通过可信通道（如受 TLS / 服务端签名保护的接口）获取 `release_vNNNN.json`，在将 manifest / patch 交给引擎前用 `casvfs_blake3()` 校验 `manifest.blake3` 与 `patches[].blake3`（或对文件做外层非对称验签）。另外，`activate_target` 刻意不强制版本号单调递增以支持线上紧急回滚，防降级（anti-rollback）由宿主自行判断。
>
> **运维提醒**：生产打包时请用 `env:` / `file:`（命令行或 `@file` 参数文件中均可）传递 `--key` 与 `--salt`，避免明文密钥出现在命令行历史或进程列表中；打包器会跟随输入目录中的符号链接（方便构建流水线拼装资源树），因此 `--in` 目录应为受控输入。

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

C ABI 2 已移除旧入口，升级时请同步更新绑定并重新编译调用方。
单文件操作和计划选文件统一使用 `_by_path` 或 `_by_id` 后缀。打开缓存的 ID 时，使用
`casvfs_open_by_id_checked` 校验映射摘要。`casvfs_list_file_paths` 和 `casvfs_list_file_ids`
都支持按标签筛选，传入 NULL 可列出全部可见文件。无路径清单需先加载匹配的文件索引才能按路径查询或列出路径。

读取：

```c
casvfs_engine_t* e = casvfs_create(store_dir, max_volume_bytes, cache_bytes);
casvfs_add_key(e, 0, public_key32);
casvfs_target_t* t = casvfs_target_create(manifest_bytes, manifest_len);
casvfs_activate_target(e, t);
casvfs_target_destroy(t);

casvfs_file_t* h = casvfs_open_by_path(e, "ab/scene_01.ab");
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
| [`docs/architecture.zh-CN.md`](docs/architecture.zh-CN.md) | 模块构成、哪些进客户端运行时、两个库的区别 |
| [`docs/casvfs_cli.zh-CN.md`](docs/casvfs_cli.zh-CN.md) | 命令参考：每个选项、配置文件的写法、典型流程、发布运维 |
| [`docs/casvfs_patch_design.zh-CN.md`](docs/casvfs_patch_design.zh-CN.md) | Patch 与 Manifest 的线格式、AAD 绑定了什么以及为什么、库/宿主职责划分、GC 规则 |

## 测试

```bash
make test                              # 108 个用例 + assert-test
CASVFS_CLI_BIN=... make test           # 让 CLI 用例也跑起来
cmake --build build/msvc-zstd          # MSVC 侧：106 个用例（2 个需要 CLI 二进制）+ ctest 3/3
./build/make/casvfs_durability_tests   # POSIX 崩溃恢复（Linux/Android only）
```

`make measure` 构建一个诊断工具，打印「挂载一个版本要多少内存」——块索引和文件表分开报，回退时
能看出是哪一项。它只打印不断言：RSS 阈值在宿主的分配器上会误报。用法
`./build/make/casvfs_measure_memory <store-dir> <manifest> <key-id:64hex>`。

Android `.so` 目前没有 dotnet 集成测试；iOS 与 Android 只验证构建产物与符号表。