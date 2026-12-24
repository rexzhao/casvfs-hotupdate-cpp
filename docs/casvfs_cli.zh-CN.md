# casvfs_cli 使用手册

[English](casvfs_cli.md) | 简体中文

面向 **CMNF fmt 13 / CPAT fmt 4**（Sorted-CDC 分片信封 + 全对象内容寻址 CAS + 无密钥分片热修 + `release_vNNNN.json` 引用指针模型）。若与 `casvfs_cli --help` 输出不一致，以程序为准。

---

## 1. 构建

### Linux / macOS

```bash
make                                   # 产物：build/make/casvfs_cli
make test                              # 需要 CASVFS_CLI_BIN 指向 CLI
```

zstd 是硬依赖，但已内置在 `third_party/zstd`（官方单文件合并版 v1.5.7），因此构建前不需要安装任何东西。

### Windows（MSVC）

```powershell
cmake -S . -B build\msvc-zstd -A x64
cmake --build build\msvc-zstd --config Release
# 产物：build\msvc-zstd\Release\casvfs_cli.exe
```

### 库的分层

| target | 内容 | 谁用 |
|---|---|---|
| `casvfs_shared` | 运行时：crypto / codec / manifest / patch(读+应用) / volume_store / vfs / casvfs_c | 游戏客户端（Android `.so`、iOS、桌面 DLL） |
| `casvfs_static` | 以上 + fastcdc / ingest / patch_build | CLI、测试、打包机 |

客户端不打包，所以 chunker 和整条 ingest 管线不进 `.so`。

---

## 2. 通用约定

### 全局选项

```
@<file>            从参数文件原地展开 CLI flag（可重复、可嵌套）
```

参数文件里直接写普通的 CLI flag（类似 gcc/clang/curl 的 `@file`），空格或换行分隔，`#` 注释，单双引号保护空格与 `#`，文件内嵌套 `@other` 相对当前文件解析，后出现的参数覆盖先出现的。支持可选的 `[cmd]` / `[cmd1, cmd2]` / `[global]` 分段（文件顶部默认全局生效），可以把所有命令的特定 flag 和公共 flag 写在同一份文件里，无需维护重复的选项表。`--salt`、`--key <id>:<secret>`、`--domain-rule` 均直接支持 `file:<path>` 和 `env:<NAME>`——生产环境应优先使用这两种间接引用，避免明文密钥出现在命令行历史或进程列表中。

`file:<path>` 是相对**进程当前工作目录**解析的，不是相对提到它的那个 `@file`。嵌套的 `@other.args` 以引用者为基准，密钥不是：密钥是后续各子命令解析自己的 flag 时才读的。所以在仓库根执行 `casvfs_cli pack @deploy/prod.args`、而 `deploy/prod.args` 里写 `--key 0:file:key.hex` 时，它找的是 `./key.hex`，不是 `deploy/key.hex`。按执行目录写相对路径（`--key 0:file:deploy/key.hex`）或用绝对路径。

`pack` 遍历 `--in` 目录及处理 `--file-list` 时会跟随符号链接（便于构建流水线拼装资源树），因此打包输入目录应为受控可信目录。

```
# deploy/casvfs/common.args —— 一条内容线所有命令共用同一份文件
[pack]
--salt    env:CASVFS_SALT
--salt-id 1
--min     4096
--avg     16384
--max     65536

[pack, sync]
--key     0:env:CASVFS_KEY0

# deploy/casvfs/v0201.args
@common.args
[pack]
--in      D:/assets/v0201
--out     D:/cdn
--version 261204
```

```bash
casvfs_cli pack @deploy/casvfs/v0201.args
casvfs_cli pack @deploy/casvfs/v0201.args --version 261205   # 临时覆盖一项
```

### 密钥模型

- 每个 `key_id` 一把 32 字节密钥。`key_id = 0` 是公开基线，其余是活动 / 预发布锁。
- 密钥**只在内存**：进程退出即消失，磁盘上没有 keyring 文件。宿主每次启动自己下发。
- 内容密钥由信封密钥派生（`derive_content_key`），所以清单里没有 per-chunk 密钥。
- 文件加密后仍是确定性可复现的：同一个输入打两次包，产物字节完全一致。

### 存储布局

```
<store>/vol_XXXX.dat          块数据
<store>/local_index.bin       ChunkID -> 位置
<store>/current_manifest.bin  当前挂载版本
```

就这三样。没有订阅文件、没有 pending 清单、没有回滚副本。

---

### FileId 与可选路径表

`pack` 默认保留路径。添加 `--store-paths false --export-file-index private/v42.cfi` 可去掉路径并单独导出索引。两种模式均可省略导出。索引包含明文路径，如需隐藏名称，请勿上传到公开 CDN。下次打包传入 `--prev-file-index private/v42.cfi`，可按路径复用 MD5 缓存，或在沿用锁定分片时重新导出其路径。切换路径模式需要提供所有沿用分片的密钥。
导出锁定分片的文件索引时必须提供匹配的上一版索引。若新输入与沿用的锁定分片重名，打包会在重写卷之前失败。
请补齐密钥并明确文件归属，或从新输入中移除重名文件。Patch 后请加载目标版本的索引，锁定分片也占用 FileId 范围。

CFI1 依次存储四字节 ASCII 标识、版本号、分片数、每个分片的密钥 ID 和文件数及逐条带长度的 UTF-8 路径，末尾是 32 字节映射摘要。整数和长度均为小端 uint32。按记录顺序从 0 编号即为 FileId。plan、sync、activate、gc、dump 可传 `--file-id 0`。无路径模式下 ls 显示 `#0` 等编号，下载筛选用 ID 或标签，自动外部落盘用标签规则。

## 3. 命令参考

### 3.1 `pack` — 打一个版本

```bash
casvfs_cli pack --in <dir> [--in <dir>...] --out <dir> --version N [--salt <64hex>] [--key 0:<64hex>] \
                [--encryption chacha20-poly1305|none] [--compression zstd|none] \
                [--channel <name>] [--meta-dir <dir>] [--prev-pack-dir <dir>] \
                [--max-pack-size <bytes>] [--prev-version <P>] [--reuse-same-version] \
                [--compact-dead-ratio R] [--max-compact-volumes N] [--force-compact-all] \
                [--no-patch] [--no-patch-rollup] \
                [--patch-rollup-max-steps N] [--patch-rollup-size-ratio R] \
                [--file-list F] [--tags T...] [--tag-prefix P...] [--exclude-tags T...] \
                [--min N] [--avg N] [--max N] [--level N] [--read-threads N]
```

**加密和压缩可独立配置。** 默认使用 `--encryption chacha20-poly1305 --compression zstd --level 3`。
加密时需要 `--salt` 和 `--key`。`--encryption none` 会公开资源和文件表，不能同时指定 `--rule` 或 `--domain-rule`。
`--compression none` 跳过资源块压缩，文件表和 MD5 旁路文件仍可压缩。

```bash
casvfs_cli pack --in ./assets --out ./cdn --version 1 --encryption none --compression none
```

- 运行时从清单识别格式，无需额外开关。公开分片保留 `key_id = 4294967295`，BLAKE3 校验覆盖文件表及下载计划中的块 ID 和长度。宿主仍须从可信渠道取得发布摘要。
- ChunkID 始终是存储字节的 BLAKE3。两项全关时即分块原文的哈希（如有打包变换，取变换后的字节）。切换模式会使相关 MD5 继承失效，存储字节变化的块需重新下载。切换到公开模式时应提供完整输入，旧的加密分片不会自动带入。
- 未加密且未压缩的块默认按需直接读取，包括 Zstd 回退的原样块。此路径绕过 LRU，日常读取不做整块校验。C++ 可设置 `VfsConfig::verify_plaintext_reads = true`，在缓存未命中时按卷帧头中的 ID 校验整个公开块。下载、卷修复和 GC 的块校验保持原样。

**全对象内容寻址（CAS）与目录隔离**

所有需要上传 CDN 的不可变对象统一采用内容寻址（文件序列化后的 BLAKE3 摘要前 16 字节 -> 32 位小写十六进制），`pack` 严格**纯追加、零覆盖、不删任何历史文件**；按版本号命名的文件全部集中在元数据侧，其中 `release/release_vNNNN.json` 是唯一带版本号的发布入口和唯一 GC Root：

- CDN 目录（`--out`，全部不可变对象，可设 `Cache-Control: immutable`）：
  - 数据分卷：`pack/<32位小写hex>.bin`（默认 256 MiB 整卷冻结；未满尾卷下次发版自动 Copy-on-Append，不覆写旧分卷；非零 `key_id` 优先装入早期冻结卷以减少尾卷滚动对活动信封的影响）
  - 版本清单：`manifest/<32位小写hex>.bin`（`CMNF` fmt 13，含规范排序的 `pack_table[]` 与全部 `key_id` 的 Sorted-CDC 分片信封 `shards[]`；与客户端 `<store>/current_manifest.bin` 100% 字节同构）
  - 增量补丁：`patch/<32位小写hex>.bin`（`CPAT` fmt 4，覆盖全部 `key_id` 的无密钥分片差量补丁，含单步补丁与 epoch roll-up 补丁，零明文墓碑，强制校验 `target_manifest_blake3`）
- CI 元数据目录（`--meta-dir`，未指定时默认等于 `--out`）：
  - 发布入口 / GC Root：`release/release_v0100.json`（唯一带版本号的入口指针，记录 `manifest` / `patches` / `rollup_patches` 的 `blake3`；不含打包统计、上传清单或时间戳）
  - 增量加速侧车：`md5/manifest_v0100.md5.zst`（按版本号独立命名，zstd 压缩存储，便于 `retain` 按存量版本同步回收）

**自定义输出路径布局（`@layout.args`）**

以上是未配置时的默认布局。若项目希望自定义目录结构或文件名，可以把以下 5 个模板 flag 放进公共参数文件 `@layout.args` 供各命令复用（或直接传 CLI 参数 `--pack-path` / `--manifest-path` 等）；`pack` / `make-patch` / `retain` / `verify` / `sync` / `plan` / `activate` / `gc` / `inspect` 均接受同名 flag：

```
# layout.args（纯 CLI flag，模板相对于 --out / --meta-dir / --cdn）
--pack-path     pack/<hash>.bin
--manifest-path manifest/<hash>.bin
--patch-path    patch/<hash>.bin
--release-path  release/<channel>/release_v<version>.json
--md5-path      md5/<channel>/manifest_v<version>.md5.zst
```

上面的值是默认布局，只为了说明写法；在 `@file` 中填与不填走完全相同的模板解析规则。

- **可用占位符与默认最小补零宽度**：
  - `<hash>`：内容寻址哈希（32 位小写十六进制，BLAKE3 前 16 字节）。**`pack-path`、`manifest-path`、`patch-path` 必须且只能使用 `<hash>`**，不可混用 `<version>` / `<channel>` 等其它占位符，不可带宽度说明；目录前缀、分隔符、扩展名均可自定。
  - `<version>`：默认最小 4 位补零（如 `0100`，宽于 4 位如 `261029` 原样输出），`release-path`、`md5-path` 必填。
  - `<channel>`：可选通道名占位符（允许 `[A-Za-z0-9._-]` 且非 `.`/`..`），可用于 `release-path`、`md5-path`。未传 `--channel` 时，独立目录段 `<channel>` 自动折叠（如 `release/<channel>/release_v<version>.json` -> `release/release_v<version>.json`）；若模板本身未写 `<channel>`，则永远不会强制插入通道目录。
- **自定义补零宽度**：支持 `<version:N>`（`N` 为 `0..16`），如 `<version:0>` 表示不补零。
- **约束**：必须为安全相对路径（禁止绝对路径、`.`/`..`、空段），五个模板之间不可互撞，同一占位符可重复出现（解析时要求值一致且严格往返匹配）。

`--max-pack-size <bytes>` 控制单卷冻结阈值，默认 `CASVFS_CDN_SEAL_VOLUME_BYTES`（`256 MiB`），设为 `0` 关闭分卷（全部写入单个未封卷，每次发版重写该唯一尾卷）。单个大于阈值的块允许独占一冻结卷。

**`release_vNNNN.json` —— 客户端版本入口**

这个文件只服务一个问题：客户端要不要更新、走哪条路线。所以它只带回答这个问题需要的东西。

- **客户端**用它回答三个问题：拉哪份清单（用 `manifest.blake3` 前 32 位 hex 套 `manifest-path` 模板，默认 `manifest/<32hex>.bin`）、怎么补到当前版本（用 `patches[].blake3` / `rollup_patches[].blake3` 前 32 位 hex 套 `patch-path` 模板，默认 `patch/<32hex>.bin`）、补完应该是什么内容。数据分卷则向引擎要 Range，由客户端按 `pack-path` 模板拼 URL。
- **retain** 把 `release_v*.json` 当作垃圾回收的唯一 GC Root。

打包统计、上传清单、发布时间戳**不在里面**：它们属于构建日志，不属于每个客户端都要下载的文件。

```json
{
  "version": 103,
  "manifest": { "bytes": 28823100, "blake3": "a1b2..." },
  "content_hash": "d4e5...",
  "patches": [
    { "from": 100, "to": 101, "patch_id": 1, "bytes": 42180,  "blake3": "778899..." },
    { "from": 101, "to": 102, "patch_id": 1, "bytes": 18920,  "blake3": "aabbcc..." },
    { "from": 102, "to": 103, "patch_id": 1, "bytes": 31040,  "blake3": "ddeeff..." }
  ],
  "rollup_patches": [
    { "from": 100, "to": 103, "patch_id": 1, "bytes": 62400,  "blake3": "1122aa...", "sealed": false }
  ],
  "patch_anchor": 100,
  "retained_versions": [100, 101, 102]
}
```

`patches` 是**保证连续**的尾链：每一项的 `to` 等于下一项的 `from`，最后一项的 `to` 等于
`version`。中间某版用了 `--no-patch` 时，链会**截短**而不是留下空洞——客户端可以无脑顺序应用。

**`patch_anchor` 与 `retained_versions` 是打包端状态**，也是仅剩的两个非客户端字段，两者都
不可从客户端字段推导：

| 字段 | 含义 | 为何不能推导 |
|---|---|---|
| `patch_anchor` | 累积补丁的起点 | 它在「本版不产累积补丁」的版本里也必须存活，那时 `rollup_patches` 是空的 |
| `retained_versions` | 要加载哪些历史清单来复用块 | 推导它意味着扫 `release/` 并加载目录下每一份清单 |

两者**都不是客户端契约**：客户端拿自己的版本去 `patches[].from` 里找起点，找不到就下整份清单。

`retained_versions` **每个 release 都输出**，base 模式为空数组——这样读取方永远不需要判断键是否存在。

打包是**字节确定性**的：索引里没有任何时间戳，同样的输入每次产出同样的字节。没有 `--published-at`
需要传。

**校验下载到的清单与 patch**

`manifest.blake3` 与 `patches[].blake3` 可以直接用 `casvfs_blake3()` 复算，不必自己实现 BLAKE3：

```c
uint8_t want[32] = { /* 从 release JSON 解出的 manifest.blake3 */ };
uint8_t got[32];
if (casvfs_blake3(bytes, len, got) != CASVFS_OK || memcmp(want, got, 32) != 0) {
    /* 传输损坏或被替换 */
}
```

同算法、同小写十六进制表示。只比长度是不够的：长度正确但内容被改写的文件能通过长度检查。

**`--no-patch` 与 `--patch-id`**

每次打包默认会为**紧邻的上一版**自动生成内容寻址补丁 `patch/<32hex>.bin`（默认 `patch_id = 1`），让老客户端只下一个小补丁而不是整份清单，并将其哈希写入 `release_vNNNN.json` 的 `patches[]`。

```bash
# 本次不生成 patch（客户端将下载完整清单）
casvfs_cli pack ... --no-patch

# 显式指定写入 PatchManifest 头部的 patch_id（默认 1）
casvfs_cli pack ... --patch-id 7
```

内容完全没有变化时（新旧清单逐字节相同）不会生成 patch——一个零变更的补丁只会让客户端白下一次。`pack` 构建 `patches[]` 链时只从上一版 `release_v<prev>.json` 读取，绝不扫描 `patch/` 目录；目录中未被引用的旧补丁交由 `retain --apply` 确定性清理。

**选择父版本与重打叶节点**

`pack` 扫描本通道的发布索引。默认沿用最高版本及其保留链，拒绝低于最高版本的版本号。
使用 `--prev-version P` 可从本通道已有的父版本创建分支或热修复，要求 `0 < P < --version`。
例如已有 v100 和 v110 时，可用 `--version 105 --prev-version 100` 创建并行分支。

覆盖已有版本必须显式传入 `--reuse-same-version`，且该版本必须是叶节点。若其他版本仍依赖它，
或本通道有损坏的发布索引，打包会失败。指定父版本也不能跳过这些检查。

因为 `pack/`、`manifest/`、`patch/` 全部采用内容寻址 `<32hex>.bin`，带 `--reuse-same-version` 重打最新版本**永远不会覆盖或删除**上一次构建的 CDN 对象——只有 `release_vNNNN.json`（及 `md5/manifest_vNNNN.md5.zst`）原子更新为指向最新一次构建。`auto_patch`、`base_version` 与 `retained_versions` 始终**排除当前版本号自身**，不会产生自引用。

```bash
# 开发期：固定 v100，改几个文件反复重打
casvfs_cli pack @./deploy/v100.args --reuse-same-version
# 发版前或定期清理未被引用的中间产物
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash
```

**可重复的 `--in <dir>` 目录叠加**

`pack` 支持重复传入多个 `--in <dir>`（或在参数文件中重复写 `--in <dir>`），按传入顺序合并为同一棵确定性虚拟文件树：同一虚拟路径出现在多个 `--in` 目录时，**后者覆盖前者**（方便平台特化文件覆写通用默认文件），并在摘要中打印 `Overridden Files` 数量。

**多通道共享 CAS 池（`--channel <name>`）**

多个平台或发布通道可以通过 `--channel <name>`（仅允许 `[A-Za-z0-9._-]` 且非 `.` / `..`；省略则使用默认根目录）共享同一个 `--out ./cdn` 对象池：

- **对象池全局共享**：`pack/`、`manifest/`、`patch/` 均为内容寻址不可变对象，跨通道共享同一目录。
- **版本记录按模板 `<channel>` 占位符隔离**：默认模板自带 `<channel>`（`release/<channel>/release_v<version>.json`、`md5/<channel>/manifest_v<version>.md5.zst`）；传入 `--channel` 时替换占位符，未传 `--channel` 时独立 `<channel>` 目录段自动折叠；若用户在模板中省略 `<channel>`，也不会被强制插入通道段。
- **跨通道零拷贝去重**：`pack` 自动扫描 `--meta-dir` / `--out` 下其他所有通道的最新存活 `release_v*.json`，校验 `manifest_blake3` 后直接读取明文 `download_plan` 建立只读共享去重池（**完全不需要其他通道密钥**）。命中的 chunk 直接引用已有 `pack/<32hex>.bin`，不写入新分卷也不重复进入 `upload_files`，且绝不污染本通道的版本号、补丁链、rollup 或 carry-over 状态。

```bash
# 多平台共享同一个 CDN 对象池
casvfs_cli pack --channel android --in ./build/common --in ./build/android \
                --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
casvfs_cli pack --channel ios     --in ./build/common --in ./build/ios \
                --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
# verify / plan / sync / activate 解析裸版本号时均支持 --channel：
casvfs_cli verify --cdn ./cdn --meta-dir ./meta --channel ios --manifest 100
```

**按 tag 分包进游戏**

```bash
# 只把章节 1-3 和核心资源打进这次发布
casvfs_cli pack --in ./assets --out ./cdn --version 261204 \
                --tags core --tag-prefix chapter_1 --tag-prefix chapter_2 --tag-prefix chapter_3 \
                --salt <64hex> --key 0:<hex>
```

`--file-list` 是严格白名单，取代递归扫描：一行一个相对路径。它是唯一能只打一棵树里某几个文件、同时不让构建垃圾混进去的方式。

**可选摘要**：行尾可以带 `@<md5>`，即游戏打包器为这个文件记录的摘要。

```
ab/ui/lobby.ab = core @aabcf4bf0dc1484b69137c949f82fa6b
```

在增量构建（本通道已有上一版 release）时，若这个摘要与上一版记录的相同，`pack` 就**不读这个文件**——切块、压缩、加密全部跳过，条目直接从上一版清单搬过来。一个没变的文件因此只花一次 stat，而不是一次完整读取。

上一版的摘要来自 pack 自己写在 `--meta-dir`（默认 `--out`）里的 `md5/manifest_v<version>.md5.zst` 旁路文件（路径由 `md5-path` 模板控制）：

```
cdn/manifest/<32hex>.bin             内容寻址清单（上传 CDN）
meta/md5/manifest_v0200.md5.zst      zstd 压缩摘要旁路，解压后一行 "md5<TAB>path"
```

旁路文件缺失、摘要对不上、文件在上一版里不存在，或者内容变换插件改过内容而调用方没有声明确实没变（`assume-transform-unchanged`）——任一情况都退回正常流程：读、切块、比对。**这个摘要只是加速器，删掉它只会变慢，不会出错。**

`build/gen_tag_filelist.py` 会从 `packagelist.txt` 自动带上摘要：

```bash
python3 build/gen_tag_filelist.py -i packagelist.txt -o tag.txt --exclude-tags dynamic,download
# 输出中每条 manifest 文件都带 @md5；download 列表里的条目没有摘要，保持原样
```

按需下载（download list）的文件只有大小、没有摘要，所以它们总是走完整流程——这些文件的内容恰恰是随手改而不改 packagelist 的那一类。

**`--tags` / `--tag-prefix` / `--exclude-tags` 必须配合 `--file-list`。** tag 来自 `--file-list` 里 `<path> = tag,tag` 的条目；没有文件清单时每个文件都归入默认 tag，筛选无从选择，所以 CLI 会直接拒绝而不是打出一个筛选完全没起作用的包。

```bash
# deploy/files_v201.txt
ab/scene_01.ab = core
ab/scene_02.ab = core,chapter_2
hd/tex/hero.ab = hd
```

三个筛选器作用在这张表上：`--tags` 与 `--tag-prefix` 取并集，`--exclude-tags` 从中剔除。没有 tag 的文件归入 `core`，所以「没分类」不会变成「永远不下」。

#### 只打包或调整发布策略

普通 `pack` 仍生成发布索引和补丁，执行版本、依赖与盐变更检查。`--pack-only` 直接构建清单和新增卷，跳过发布历史扫描、发布门禁、索引、补丁和摘要 sidecar。请自行管理输出对象的上传和保留，`retain` 无法从发布索引发现独立清单。

```bash
casvfs_cli pack --pack-only --in ./assets --out ./objects --version 101 \
    --reuse-manifest ./base.bin --prev-pack-dir ./cdn --key 0:env:BASE_KEY --salt env:SALT
```

`--reuse-manifest` 可重复，按顺序提供历史，最后一份作为基线。复用的卷不会自动复制到输出目录。`--pool-manifest` 可重复提供共享块池。共享池只复用 `--out` 下已存在、大小符合清单的卷，`--prev-pack-dir` 不改变共享池的查找位置。

只继承锁定信封时，可用空输入目录和 `--carry-locked`，加密模式仍需 `--salt`，无需提供旧密钥。新增文件需要对应的密钥。

要跳过未变化文件的读取，传入基线及 `--previous-digests` 和 `--source-digests`。每行用制表符分隔摘要和虚拟路径，路径唯一。也可用 `--file-list` 的 MD5 作为当前摘要。仅使用可信的摘要，相同的值可能直接复用旧内容。

| 选项 | 普通发布默认值 | `--pack-only` 默认值 |
|---|---|---|
| `--default-tag T` 或 `--no-default-tag` | `core` | 无标签 |
| `--key-order legacy\|numeric\|input` 或逗号分隔的 key ID | `legacy`，0 排最后 | `input`，不按 key 重排 |
| `--carry-locked all\|none` 或逗号分隔的 key ID | 继承所有锁定信封 | 不继承 |
| `--append-to-tail true\|false` | 追加到尾卷 | 不追加 |
| `--compact-dead-ratio` | 0.40 | 0，关闭自动整理 |
| `--allow-empty` | 拒绝空目录 | 允许空目录 |

### 3.2 `plan` — 看还缺什么

```bash
casvfs_cli plan --store <dir> [--manifest <path|version> | --from-seed] [--cdn <dir>] [--meta-dir <dir>] [--verbose] [--json] \
                [--tag T...] [--file P...] [--locked-key-id N...] [--patch <path>...] \
                [--key id:64hex...]
```

只读。打印缺失的块数、字节数、以及合并后的 HTTP Range 情况。

**`--manifest` 可以只写版本号**（如 `--manifest 261204`），CLI 会先在 `--meta-dir`（再退到 `--cdn`）读取 `release/release_v261204.json`，再按其 `manifest.blake3` 前 32 位 hex 套 `manifest-path` 模板定位 `manifest/<32hex>.bin`。`sync` / `activate` / `verify` 同理。若该版本的 `release_vNNNN.json` 不存在，会明确提示可能已被 `retain` 清理。

**`--tag` / `--exclude-tag`**：两条独立选项，各自可重复出现，**都不做逗号分割**。

```bash
--tag main --tag pet --exclude-tag starter
--tag=main --tag=pet --exclude-tag=starter   # 等价写法
```

不用「逗号分隔 + `-` 前缀」是因为 tag 名本身是数据：逗号可能是名字的一部分，而以 `-` 开头的
tag 在那种方案下永远无法表达。一个选项一个值，就没有这两类歧义。

排除优先于包含：同时带 `main` 和 `starter` 的文件**不会**被
`--tag main --exclude-tag starter` 选中。`--file` 指定的路径仍会被选中——指名一个文件比 tag
列表更精确。

只有 `--exclude-tag` 没有 `--tag` 时表示「除这些以外、这个客户端能读的全部」。

空值（`--tag=`、`--tag ""`）直接报错，不会静默跳过。

CLI 打包默认给未分类的文件加上 `core`，可用 `--exclude-tag core` 排除它们。库直接打包时允许标签列表为空，这些文件不会匹配 `core`。

**`--locked-key-id`**：预下载某个尚未解锁的活动。未解锁的信封没有可读的文件表，tag / 文件路径都够不着它，只能按 key_id 指名——指名后它自己的 `download_plan` 整份纳入。

边界语义：

| 情况 | 行为 |
|---|---|
| 什么都没传（未设置任何 selector） | 整个 release |
| 只传 `--locked-key-id 20101` | **只有** 20101，公开资源 0 字节 |
| `--tag core` + `--locked-key-id 20101` | core 的块 + 20101 整份，跳过 `hd_tex` 和其他活动 |
| 已经持有 20101 的密钥 | 改按 tag 过滤——否则解锁后还会继续拉它排除的 tag |

### 3.3 `sync` — 下载并落盘

```bash
casvfs_cli sync --store <dir> --cdn <dir> [--manifest <path|version> | --from-seed] [--patch <path>...] \
                [--key id:64hex...] [--tag T...] [--file P...] [--locked-key-id N...] \
                [--max-vol N] [--max-gap N] [--max-range N] [--delay ms] [--flush-bytes N] \
                [--activate | --mount-only | --persist-only | --activate-persist] [--prepare-seed]
```

默认情况下，`sync --manifest` 下载内容并更新索引。用 `--activate` 同时尝试激活目标版本。

**制作只读 Seed** 可在 `pack` 完成后单独运行。例如只内置带有 `core` 标签的资源。

```bash
casvfs_cli sync --prepare-seed --store ./seed --cdn ./cdn --meta-dir ./meta \
    --manifest 100 --tag core --key 0:env:BASE_KEY
```

`--prepare-seed` 将 `--store` 作为输出目录。同步完成后，它将索引原子替换为按 Chunk ID 排序的完整快照，再激活完整目标清单。过滤只影响下载内容，FileId 与 CDN 保持一致。省略筛选参数可下载全部资源。可重复传入 `--key`。

请使用独立制作目录。重复运行可续传和补充资源，也会保留先前下载的块。若需精确控制出包范围，应使用空目录。此选项不能与 `--seed` 或 `--patch` 同用。只有命令成功后才分发目录中的 `local_index.bin`、`vol_*.dat` 和 `current_manifest.bin`。失败时已提交的批次可供重试。

`--patch` 可以重复，多条会**串成一条链**叠在已挂载版本上：

```bash
casvfs_cli sync --store ./s --cdn ./cdn \
                --patch ./cdn/patch/<32hex_1>.bin \
                --patch ./cdn/patch/<32hex_2>.bin --key 0:<hex>
```

链的价值在**只下末端需要的块**：patch1 改过、patch2 又改的文件只按 v102 下载；patch1 加了、patch2 删了的文件一块都不下。断链（`base_version` 接不上）会被拒绝并指出差在哪一步。

`plan` 和 `sync` 都可以用 `--manifest` 或 `--from-seed` 指定补丁基线。省略基线时，从当前挂载版本开始。单用 `sync --patch` 只在本次进程挂载末端。旧用法 `sync --manifest … --patch … --activate` 还会下载并持久化基线，保证重启后可读取基线文件。

`plan`、`sync`、`activate` 的 `--select-none` 清空前面所有选择器，后续可以重新添加。空集让 `activate` 跳过缺块检查。`sync --flush-bytes N` 指定批量提交阈值，默认 64 MiB。成功退出前会提交最后一批。

`plan` 和 `sync` 使用相同的存储选项。`--external-path-glob` 和 `--external-tag-glob` 可重复，匹配文件会以**明文**导出到 `ext/`。请给通配符加引号。

- `--storage auto` 默认允许复用外部副本，独占块可以只保存在外部文件中。
- `--storage volume` 忽略外部规则并要求卷内副本。
- `--storage both` 需要至少一条外部规则，同时保存匹配文件和卷内副本。要在 GC 后保留双份，使用 `gc --keep-volume-copies`。

```bash
casvfs_cli sync --store ./s --cdn ./cdn --manifest 101 --key 0:env:BASE_KEY \
    --external-path-glob 'video/*' --storage both --activate-persist
```

`--delay` 给每个 Range 加人工延迟，用来在本地模拟慢链路、中途 Ctrl+C 观察崩溃恢复。

### 3.4 `activate` — 挂载

```bash
casvfs_cli activate --store <dir> [--manifest <path|version> | --from-seed] [--patch <path>...] \
                    [--mount-only | --persist-only | --activate-persist] [--allow-locked] \
                    [--tag T...] [--file P...] [--key id:64hex...]
```

`activate` 和 `sync --activate` 默认持久化基线并在当前进程挂载补丁链。以下模式互斥，两条命令都支持，使用 `sync` 时直接用所选模式替换 `--activate`。

- `--mount-only` 只在当前进程挂载，不改可写清单。
- `--persist-only` 将合并后的末端清单写入 `current_manifest.bin`，下次启动生效。
- `--activate-persist` 写入末端清单并立即挂载。

默认要求非空目标至少有一个可解锁的分片。`--allow-locked` 允许全锁定目标，已有密钥仍需通过认证。

传了 `--tag` / `--file` 就只校验所选文件就绪；都没传就校验全量。**库本身不检查 store**——「准备好可以挂载了」是宿主的判断（先跑 `plan` 到 `missing_chunks == 0`，或者靠 `is_file_ready` 驱动）。这让「只下 core 就先进游戏」成为可能。

缺块的文件不会消失：能按名字打开，`read_at` 返回错误而不是零值。

### 3.5 `make-patch` — 从两个版本无密钥导出热修

```bash
casvfs_cli make-patch --from <manifestA.bin> --to <manifestB.bin> \
                      [--out <dir>] [--patch <id>] [--max-shards N]
```

**完全不需要任何密钥**：直接反序列化两份 `CMNF` fmt 13 清单，比对所有 `key_id` 的 Sorted-CDC 分片身份 `ShardKey16`，仅携带变更或新增的分片与规范 `target_pack_table`，产出内容寻址的 `CPAT` fmt 4 `patch/<32hex>.bin`（`--patch` 缺省为 `1`）。无明文墓碑，且记录 `base_manifest_blake3` 与 `target_manifest_blake3` 供合并期逐字节验真。构造与合并算法详见 `docs/casvfs_patch_design.md`。

### 3.6 `dump` — 导出明文

```bash
casvfs_cli dump --store <dir> (--file <virtual path> | --file-id <id>) --out <path|->
```

必须指定 `--out`。使用 `--out -` 将原始字节写入标准输出。无路径清单可用 `--file-id` 指定目标版本内的文件。

### 3.7 `ls` — 列出已解锁文件

```bash
casvfs_cli ls --store <dir> [--tag T] [--status]
```

默认列出当前挂载版本的可读文件。`ls --details` 显示文件 ID、key ID、大小、标签及可用路径。`ls --manifest ./base.bin --key 0:env:BASE_KEY` 可离线列出目标，无需 `--store`。`--status` 需要本地仓库。

`ls` 和 `dump` 均可临时指定 `--manifest` 或 `--from-seed` 并叠加多个 `--patch`，不会替换可写清单。`dump` 只读取本地已有数据。

### 3.8 `gc` — 回收

```bash
casvfs_cli gc --store <dir> [--threshold 0.35] [--max-volumes 3] \
              [--tag T...] [--file P...] [--keep-manifest <path>...] [--key id:hex...]
```

标记-清除-整理。谁的块保活：

| 对象 | 规则 |
|---|---|
| 已挂载版本中匹配过滤条件的文件 | 保活 |
| 未解锁的信封 | 默认全部保留，可按 key ID 独立选择 |
| 认证失败的封套 | 整份保活（只限这一封，不连累其他） |
| 仍被打开的文件句柄引用 | 保活 |
| 已应用 patch 的基准版本 | 保活（重启后还要服务它） |
| `--keep-manifest` 指定的清单 | 整份保活（预下载未挂载、留作回滚） |

`--no-files` 将可读文件选为空集。`--locked-key-id N` 可重复，限定保留的锁定信封，`--no-locked-keys` 全部取消。两个维度互相独立，`--keep-manifest` 等保护仍然生效。`--keep-seed-copies` 保留与 Seed 重复的存活副本，`--keep-volume-copies` 保留已有外部文件的存活卷内副本。两者都不会保留无引用数据。

`--threshold` 是卷的死块比例，超过就整理；`--max-volumes` 限制单次整理的卷数。

#### `scrub`

```bash
casvfs_cli scrub --store <dir> [--seed-dir <dir>] [--key id:secret] [--json]
```

扫描可写卷，保留健康块并从索引剔除坏块，仅截断无法恢复的尾部。Seed 保持只读。
传入相应密钥可校验当前已解锁文件的外部副本。损坏或缺少校验信息的副本可能被删除。
文件被占用时请释放句柄后重试，随后用 `plan` 和 `sync` 补齐缺失数据。执行前结束更新会话。

### 3.9 `retain` — 确定性 CDN 对象垃圾回收（Mark → Verify → Sweep）

```bash
casvfs_cli retain --cdn <dir> [--meta-dir <dir>] [--apply] [--verify-hash] [--json] [--verbose]
```

`retain` 只清 CDN，`gc` 只清客户端本地 store，两者不是别名：`gc --apply` 会把本地卷回收当成 CDN 清理来理解，所以消歧规则已经去掉。

以 `--meta-dir`（缺省 `--cdn`）下所有通道现存的 `release/release_vNNNN.json` 及 `release/<channel>/release_vNNNN.json` 作为联合 **Multi-Root GC Root**（`retain` 禁止传入 `--channel`，防止单通道误删其他通道仍在引用的共享 `pack/`），执行严格三段式 **Mark → Verify → Sweep**，**完全不依赖文件 mtime 或系统时钟**（同一磁盘状态多次运行结果 100% 一致）：

1. **Mark（多通道联合两层标活）**：解析全部通道的 `release/release_vNNNN.json` 与 `release/<channel>/release_vNNNN.json`（任一通道 JSON 损坏、版本号冲突、或目录为空无任何 release 时立即失败中止）：
   - 保活该通道该版本的 `manifest/<hash>.bin`（`CMNF` fmt 13）、`md5/[<ch>/]manifest_vNNNN.md5.zst`；
   - 保活该版本声明的全部 `patches[]` 与 `rollup_patches[]` 对应的 `patch/<hash>.bin`（`CPAT` fmt 4）；
   - 反序列化上述 `Manifest` 与 `PatchManifest`，保活 `m.pack_table` 与 `pm.target_pack_table` 引用的全部 `pack/<hash>.bin`。
2. **Verify（验活）**：对全部保活对象校验磁盘文件存在且大小完全匹配（`pack` 匹配 `byte_size`、`manifest`/`patch` 匹配对应声明字节数）；传入 `--verify-hash` 时额外流式复算所有保活 `manifest`、`patch`、`pack` 的 BLAKE3（前两种校验完整 32 字节，`pack` 校验前 16 字节与文件名一致）。**只要任一在役版本或任一被引用对象缺失、截断或哈希不符，立即返回非零并中止，绝不删除任何文件。**
3. **Sweep（清除）**：仅扫描 `pack/`、`manifest/`、`patch/`、`md5/[<ch>/]` 中符合对应路径模板的未被标活文件（绝不触碰 `release/` 或非模板文件）。只要仍有任意通道在引用某共享 `pack`，该 `pack` 绝对保留。默认 dry-run 只报告待删清单与字节数；传入 `--apply` 后才真正执行删除。

**下线历史版本的运维流程**：

```bash
# 1. 删掉不再提供服务的旧版本入口指针（唯一 GC Root）
rm ./meta/release/release_v0100.json ./meta/release/release_v0101.json

# 2. 先 dry-run 核对将要清理的孤儿对象（支持 --json 供脚本消费，--verbose 解释为何可删）
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --verbose
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --json

# 3. 确认无误后执行清理（推荐带 --verify-hash 顺带对在役全量对象做一次完整校验）
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash
```

`--json` 的 `deletable_files[]` 每项带 `path`、`bytes`、`scope`：

| `scope` | 位置 | 能否直接删对象存储 |
|---|---|---|
| `cdn` | `--cdn` 下的 `pack/`、`manifest/`、`patch/` | 可以 |
| `meta` | `--meta-dir` 下的 `md5/` | 通常不能，这些是构建机本地元数据 |

`--meta-dir` 和 `--cdn` 分开放时（元数据留本地、只有 `--cdn` 同步到 OSS/S3），CI 脚本要按 `scope == "cdn"` 过滤，否则会把 `md5/manifest_vNNNN.md5.zst` 这类路径也发给对象存储。

`deletable_bytes` 是待删总量，`reclaimed_bytes` 是 dry-run 下恒为 0、`--apply` 下为实际成功删除的字节数。

### 3.10 `verify` — 核对 CDN 目录完整性

```bash
casvfs_cli verify --manifest <path|version> [--cdn <dir>] [--meta-dir <dir>] [--channel <name>]
```

按清单里每个 `(pack_hash, remote_offset, comp_len)` 检查对应内容寻址分卷 `pack/<32hex>.bin` 是否存在、长度是否覆盖。

### 3.11 `inspect` — 看一份清单

```bash
casvfs_cli inspect --manifest <path> [--key id:hex...]
```

打印版本、格式版本、每个信封的状态（`[UNLOCKED]` / `[LOCKED: no key]` / `[LOCKED: key present but the envelope does not open]`）和解出的文件。

### 3.12 `rebuild-index` — 从卷重建索引

```bash
casvfs_cli rebuild-index --store <dir>
```

扫描每个 `vol_XXXX.dat` 的 44 字节帧头重建 `local_index.bin`。每块都用 BLAKE3(密文) 与帧头里的 `chunk_id` 交叉验证——CRC32 不覆盖 header 里的 `chunk_id`，只靠它会让错配的块混进索引。

可写索引达到 16,384 条记录后，普通提交会在 v1 快照后追加带 CRC32 的增量，每 128 批重写一次快照。
每批先同步数据卷，再同步索引。启动时若仅卷尾有新增数据，会验证并恢复完整帧，截去残帧。
若索引前缀不可信、缺卷或卷变短，则扫描全部卷。刷盘结果不确定时，存储会暂停写入、GC 和索引卸载，直到修复成功。

此命令始终生成完整的 v1 快照。向旧版客户端分发只读 seed 前，先在可写的制作目录中执行此命令。
旧版客户端无法将带增量的索引加载为 seed，打开这类可写仓库时则可能触发全卷重建。

### 3.13 `diff-dedup` — 量两版之间的复用率

```bash
casvfs_cli diff-dedup --old <dir> --new <dir> [--min N] [--avg N] [--max N]
```

只测块级复用，不产生任何产物。发布前判断「这次更新有多少字节真的要重下」用它。

### 3.14 `genkey` — 派生密钥

```bash
casvfs_cli genkey <label>
```

由 label 经 BLAKE3 派生 32 字节 hex。确定性，方便测试与本地复现；生产密钥应由 CSPRNG 生成。

---

## 4. 典型流程

### 客户端如何把 `release_vNNNN.json` 变成一条更新路线

这是宿主策略，不是库的行为，也是大多数接入方会写两遍的地方。能跑的形态：

```
route(current, release) -> Plan
    if current == release.version:
        return NothingToDo                       // casvfs_mounted_version()，O(1)

    // 1. 先做最便宜的判断：当前挂载视图是否已经等于发布的内容？
    //    能抓住「重打过但内容相同」和「更新只做了一半」。
    if casvfs_current_content_hash() == release.content_hash:
        return NothingToDo

    // 2. 收集候选路线。roll-up 是从更早锚点一跳到位，线性链是一版一跳。
    //    两者在 release index 里都是内容寻址的，算代价只需要把大小加起来。
    chain  = contiguous_suffix(release.patches, ending_at = release.version)
    rollup = release.rollup_patches where from <= current < to

    // 3. 在所有「第一步正好从 current 出发」的路线里挑总字节最小的。
    //    起点对不上的路线再小也用不了——补丁根本叠不上去。
    best = argmin(total_bytes) over { rollup_steps(current) } + { chain_steps(current) }
    if best is empty:
        return FullManifest                      // 没有可用路线：直接下整份清单

    // 4. 上限：比清单还贵的路线是「更慢的下载」，不是「更小的下载」。
    //    打包器发布 roll-up 时用的是同一条规则，所以这里很少触发——但手工造的发布仍可能踩。
    if best.total_bytes >= release.manifest.bytes:
        return FullManifest

    return PatchRoute(best)

apply(route):
    // 不要信任传输。在库里看到字节之前先验。
    fetched_manifest = http_get(release.manifest.blake3 -> manifest/<32hex>.bin)
    assert blake3(fetched_manifest) == release.manifest.blake3

    for step in route.steps:
        bytes = http_get(patch_path(step.blake3))
        assert blake3(bytes) == step.blake3           // 用 casvfs_blake3()，不要自己再实现一份
        assert step.from == target.tip_version()      // 链必须首尾相接
        casvfs_target_add_patch(target, bytes, len)   // 断链会被拒绝，并说明断在哪

    plan_ranges(target)      // casvfs_plan_build：只按链末端计价
    fetch_and_commit(...)
    casvfs_activate_target_persist(target)            // 无密钥合并，原子落盘
    assert casvfs_mounted_version() == release.version
```

三个容易做错的细节：

- **用 `casvfs_blake3()` 校验**，不要再实现一份 BLAKE3。`release.manifest.blake3` 与
  `patches[].blake3` 就是这个函数的输出。
- **防降级由宿主负责。** `activate_target_persist` 刻意不拒绝更低版本，紧急回滚才做得到。要禁止
  降级，就在激活前跟你持久化的高水位版本比——库不会替你做。
- **`begin_update_session` / `end_update_session` 必须配对。** 漏一次会让块索引常驻内存，并让
  `casvfs_run_gc` 一直返回 `CASVFS_ERR_BUSY`。

### 首次发布

```bash
casvfs_cli genkey prod-main            # 得到 salt 与 key0
casvfs_cli pack --in ./assets_v1 --out ./cdn --meta-dir ./meta --version 261204 \
                --salt <64hex> --key 0:<64hex>
casvfs_cli verify --manifest 261204 --cdn ./cdn --meta-dir ./meta
```

### 客户端首装

```bash
casvfs_cli plan     --store ./s --manifest 261204 --cdn ./cdn --meta-dir ./meta
casvfs_cli sync     --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --key 0:<hex>
casvfs_cli plan     --store ./s --manifest 261204 --cdn ./cdn --meta-dir ./meta   # missing_chunks == 0
casvfs_cli activate --store ./s --manifest 261204 --cdn ./cdn --meta-dir ./meta --key 0:<hex>
```

### 只装核心资源，其余边玩边下

```bash
casvfs_cli sync     --store ./s --cdn ./cdn --manifest ./cdn/m.bin --tag core --key 0:<hex>
casvfs_cli activate --store ./s --manifest ./cdn/m.bin --tag core --key 0:<hex>
# 之后按需补：
casvfs_cli sync     --store ./s --cdn ./cdn --manifest ./cdn/m.bin --tag chapter_2 --key 0:<hex>
```

### 预下载一个还没开放的活动

```bash
casvfs_cli plan --store ./s --manifest ./cdn/m.bin --locked-key-id 20101 --verbose
casvfs_cli sync --store ./s --cdn ./cdn --manifest ./cdn/m.bin --locked-key-id 20101 --key 0:<hex>
# 没有 20101 的密钥也能下载：块是密文，客户端本来就读不出内容
# 活动开始、宿主下发 20101 的密钥后，文件立刻可读
```

### 热修

```bash
casvfs_cli make-patch --from ./cdn/manifest/<hash_v100>.bin --to ./cdn/manifest/<hash_v101>.bin \
                      --out ./cdn --patch 1
casvfs_cli sync --store ./s --cdn ./cdn \
                --patch ./cdn/patch/<32hex>.bin --key 0:<hex>
# patch 直接生效，不需要 activate
casvfs_cli gc   --store ./s --threshold 0.35 --max-volumes 3 --keep-manifest ./cdn/manifest/<hash_v101>.bin
```

### 回收

```bash
# CDN 侧：先删掉过期版本的 release_vNNNN.json，再 dry-run 检查，最后 --apply 清理
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --verbose
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash
# 客户端侧：只保留 core，回收其余
casvfs_cli gc     --store ./s --tag core
```

---

## 5. 只读 Seed 层（`--seed`）

商店安装包可以内置一份只读 store（例如用 `sync --tag starter` 预构建的 2 GB 目录），挂到可写
目录**下面**。`plan` / `sync` / `activate` / `gc` / `scrub` / `ls` / `dump` 都接受 `--seed <dir>`。

```bash
casvfs_cli plan --store ./storage --seed ./seed_store --manifest 100 --cdn ./cdn --meta-dir ./meta
```

Seed 中已有的块直接读取。`--seed-policy` 控制如何选择清单。

- `auto` 是 CLI 默认值。可写清单缺失、Seed 版本更新或已有绑定指向另一份 Seed 时，优先使用 Seed。查询命令只预览，`sync`、`gc` 和 `scrub` 接管已有可写清单时会持久化选择。
- `writable` 采用库默认值，只有可写清单缺失才回退到 Seed。
- `chunks` 只复用 Seed 数据，不自动挂载 Seed 清单。

`ls --store ./s --seed ./seed --seed-status` 可在自动接管前查看版本和绑定变化。显式指定 `--from-seed` 可以在任何策略下选取 Seed 清单，不能与 `--manifest` 同用。例如，确认就绪后执行以下命令。

```bash
casvfs_cli activate --store ./s --seed ./seed --from-seed --activate-persist --key 0:env:BASE_KEY
```

**seed 目录只读。** 任何路径都不会向它写入、截断、重命名或删除文件。`local_index.bin` 缺失、
损坏，或它引用的某个 `vol_XXXX.dat` 不存在/被截断，`init()` 直接失败而不是静默忽略——否则客户端
会无声重下整份 seed 的内容。

`gc` 只扫可写层，默认回收 Seed 已提供的重复块和外部文件。设置 `--keep-seed-copies` 可保留仍有引用的可写副本，无引用的副本照常回收。

## 6. 发布运维

**CDN 全对象不可变，以 `release_vNNNN.json` 为唯一发布与回收入口。**

每次 `pack` 纯追加产出新的 `<32hex>.bin` 对象，并把它们作为 `Upload Files` 清单打印出来：
- **上传顺序是有意的**：清单只列出本次写入的不可变对象（`pack/`、`manifest/`、`patch/`），**不含** `release_vNNNN.json` 自己。先按清单上传全部对象，最后才上传 `release_vNNNN.json`——反过来会让客户端在对象就位之前就发现新版本入口，读到悬空引用。
- 不会覆盖任何旧对象，不存在新旧版本并发读冲突。
- 客户端总是从 `release_v<latest>.json` 读取 `manifest.blake3` / `patches[].blake3` / `rollup_patches[].blake3` 并用 `casvfs_blake3()` 校验。
- 下线旧版本只需删除对应的 `release_vNNNN.json`，再运行 `casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash` 即可确定性收回不再被引用的 `pack/`、`manifest/`、`patch/`、`md5/`。

**`verify` 把「pack 缺失」提前到发版时。** `verify --manifest <version|path> --cdn <dir> [--meta-dir <dir>]` 逐分卷检查存在性与字节区间覆盖，返回非零就是客户端会遇到的 404。

**salt 变了，一切归零。** `chunk_id` 与 `enc_key` 都由 salt 派生，所有增量去重收益都建立在 salt 不变之上。轮换 salt 等于重开一条内容线，必须在没有存量客户端时单独处理。`--allow-salt-change` 存在但不要在正常发版里用。
