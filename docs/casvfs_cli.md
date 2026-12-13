# casvfs_cli 使用手册

面向 **fmt 10**。若与 `casvfs_cli --help` 输出不一致，以程序为准。

---

## 1. 构建

### Linux / macOS

```bash
make                                   # 产物：build/make/casvfs_cli
make test                              # 需要 CASVFS_CLI_BIN 指向 CLI
ZSTD_DIR=$HOME/zstd-dev/pfx make       # zstd 装在非标准前缀时
```

zstd 是硬依赖，没有它读不了任何当前的 pack。找不到 `zstd.h` 时构建直接报错，不会静默降级到别的编码。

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
--config <file>    从配置文件读选项（可重复，'include = x' 可嵌套）
--dump-config      打印合并后的最终配置，不执行命令
```

行格式 `key = value`，`#` 注释，`[pack]` `[sync]` 等分段。`salt` / `key` 支持 `file:<path>` 和 `env:<NAME>`——生产环境应优先通过 `--config` 搭配这两种间接引用，避免明文密钥出现在命令行历史或进程列表中。命令行覆盖配置文件。

`pack` 遍历 `--in` 目录及处理 `--file-list` 时会跟随符号链接（便于构建流水线拼装资源树），因此打包输入目录应为受控可信目录。

```
# deploy/casvfs/common.conf —— 一条内容线共用
salt    = env:CASVFS_SALT
salt-id = 1
min     = 4096
avg     = 16384
max     = 65536

# deploy/casvfs/v0201.conf
include  = common.conf
[pack]
in       = D:/assets/v0201
out      = D:/cdn
version  = 261204
pack-mode = base
key      = 0:env:CASVFS_KEY0
```

```bash
casvfs_cli pack --config deploy/casvfs/v0201.conf
casvfs_cli pack --config deploy/casvfs/v0201.conf --version 261205   # 临时覆盖一项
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

## 3. 命令参考

### 3.1 `pack` — 打一个版本

```bash
casvfs_cli pack --in <dir> --out <dir> --version N --salt <64hex> --key 0:<64hex> \
                [--meta-dir <dir>] [--prev-pack-dir <dir>] \
                [--max-pack-size <bytes>] [--prev-manifest <path>...] \
                [--compact-dead-ratio R] [--max-compact-volumes N] [--force-compact-all] \
                [--no-patch] [--no-patch-rollup] \
                [--patch-rollup-max-steps N] [--patch-rollup-size-ratio R] \
                [--file-list F] [--tags T...] [--tag-prefix P...] [--exclude-tags T...] \
                [--min N] [--avg N] [--max N] [--level N] [--read-threads N]
```

**统一产物命名与目录隔离**

每种产物一个目录，因为它们的清理和上传节奏不同：分卷内容寻址、越积越多；清单一版一份；补丁一版对一份，最早过期。

- CDN 目录（`--out`）：
  - 完整版本清单：`manifest/manifest_v0100.bin`
  - 内容寻址数据分卷：`pack/<32位小写hex>.bin`（默认 256 MiB 整卷冻结；未满尾卷下次发版自动 Copy-on-Append，不覆写旧分卷）
- CI 元数据目录（`--meta-dir`，未指定时默认等于 `--out`，无需上传 CDN）：
  - 发布入口：`release/release_v0100.json`（面向客户端，见下方说明）
  - 构建记录：`build/build_vNNNN.conf`（每个版本都写，脱敏后的生效配置）
  - 增量加速侧车：`manifest/manifest_v0100.bin.md5.zst`（zstd 压缩存储，读取兼容旧纯文本 `.md5`）

**自定义输出路径布局（`common.conf`）**

以上是未配置时的默认布局（分卷默认落在 `pack/<hash>.bin`）。若项目希望自定义目录结构或文件名，可在 `common.conf` 顶层（全局段）配置以下 5 个相对路径模板（同时支持同名 CLI 参数 `--pack-path` 等临时覆盖）；`pack` / `make-patch` / `retain` / `verify` / `sync` / `plan` 共享同一套配置：

```ini
# common.conf（顶层全局段，模板相对于 --out / --meta-dir / --cdn，不会按 .conf 目录重定位）
pack-path     = pack/<hash>.bin
manifest-path = manifest/manifest_v<version>.bin
release-path  = release/release_v<version>.json
build-path    = build/build_v<version>.conf
patch-path    = patch/manifest_patch_v<from>_to_v<to>_p<patch>.bin
```

上面的值是默认布局，只为了说明写法；不改配置就是这些。

- **可用占位符与默认最小补零宽度**：
  - `<hash>`：内容寻址分卷哈希（32 位小写十六进制；**`pack-path` 必须且只能使用 `<hash>`**，不可混用 `<version>` 等其它占位符，不可带宽度说明；目录前缀、分隔符、扩展名均可自定）
  - `<version>`、`<from>`、`<to>`、`<patch>`：默认最小 4 位补零（如 `0100`，宽于 4 位如 `261029` 原样输出）
- **自定义补零宽度**：支持 `<name:N>`（`N` 为 `0..16`），如 `<version:0>` 表示不补零，`<patch:2>` 表示至少 2 位补零。
- **MD5 加速侧车**：自动跟随 `manifest-path`，落在 `--meta-dir` 下的 `<manifest-path>.md5.zst`（如 `meta/manifest/manifest_v0100.bin.md5.zst`），无需单独配置。
- **约束**：必须为安全相对路径（禁止绝对路径、`.`/`..`、空段），相邻占位符之间需有字面量分隔符，同一占位符可重复出现（解析时要求值一致且严格往返匹配）。

`--max-pack-size <bytes>` 控制单卷冻结阈值，默认 `CASVFS_CDN_SEAL_VOLUME_BYTES`（`256 MiB`），设为 `0` 关闭分卷（全部写入单个未封卷，每次发版重写该唯一尾卷）。单个大于阈值的块允许独占一冻结卷。

**`release_vNNNN.json` —— 客户端版本入口**

面向两类读者，它们想要的东西不同：

- **客户端**要回答三个问题：拉哪份清单、怎么补到当前版本、补完应该是什么内容。它从不直接
  寻址 pack，而是向引擎要 Range；每个分卷的 URL 由客户端自己持有的路径模板渲染（与打包侧
  `path-layout` 同一套语义），不从这份 JSON 读。
- **运维/CDN** 要在把客户端指过来之前确认镜像完整：这一版一共几个分卷、总共多大。
  `packs` 就是为这个存在的。

所以 `packs` 只公布**汇总**，不列举文件名——列出来就是把项目级的命名约定复制到线上，
两份副本只会越差越远。

```json
{
  "version": 103,
  "base_version": 100,
  "mode": "delta",
  "salt_id": 1,
  "published_at": "2026-12-04T09:15:30Z",
  "manifest": { "bytes": 28412900, "blake3": "a1b2..." },
  "content_hash": "d4e5...",
  "packs": {
    "kind": "delta",
    "bytes": 8123456,
    "chunks": 1289,
    "volume_count": 1
  },
  "envelope_content_hashes": { "0": "112233...", "9": "445566..." },
  "patches": [
    { "from": 100, "to": 101, "patch_id": 1, "bytes": 42180,  "blake3": "778899..." },
    { "from": 101, "to": 102, "patch_id": 1, "bytes": 18920,  "blake3": "aabbcc..." },
    { "from": 102, "to": 103, "patch_id": 1, "bytes": 31040,  "blake3": "ddeeff..." }
  ],
  "patch_anchor": 100,
  "rollup_patches": [
    { "from": 100, "to": 103, "patch_id": 1, "bytes": 62400,  "blake3": "1122aa...", "sealed": false }
  ],
  "retained_versions": [100, 101, 102]
}
```

`patches` 是**保证连续**的尾链：每一项的 `to` 等于下一项的 `from`，最后一项的 `to` 等于
`version`。中间某版用了 `--no-patch` 时，链会**截短**而不是留下空洞——客户端可以无脑顺序应用。

**`base_version` 与 `retained_versions` 是两个不同的问题**，名字刻意分开：

| 字段 | 含义 | 读者 |
|---|---|---|
| `base_version` | 这一版是**针对哪个版本打的 delta** | 打包侧 |
| `retained_versions` | 本版清单**仍引用**哪些历史清单（后续 delta 可复用其块） | 打包侧 / 保留策略 |

两者**都不是客户端契约**：客户端拿自己的版本去 `patches[].from` 里找起点，找不到就下整份清单。

`retained_versions` **每个 release 都输出**，base 模式为空数组——这样读取方永远不需要判断键是否存在。
早期的 `base_versions` 因此改名：它和 `base_version` 只差一个字母却回答不同问题，是歧义来源。
读取端两者都认，所以用旧版本打过包的目录仍然可用。

**`published_at`**

ISO 8601 UTC（`YYYY-MM-DDTHH:MM:SSZ`）。灰度、回滚判断、缓存过期都用它。
默认取打包时的墙上时间；需要可重现构建（同样的输入产出同样的 JSON）时用 `--published-at` 固定：

```bash
casvfs_cli pack ... --published-at 2026-12-04T09:15:30Z
```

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

每次打包默认会为**紧邻的上一版**自动生成 `patch/manifest_patch_v<from>_to_v<to>_p<id>.bin`，让老客户端
只下一个小补丁而不是整份清单。

```bash
# 本次不生成 patch（客户端将下载完整清单）
casvfs_cli pack ... --no-patch

# 指定 patch 编号而不是自动取「同 (from,to) 的最大编号 + 1」
casvfs_cli pack ... --patch-id 7
```

内容完全没有变化时（新旧清单逐字节相同）不会生成 patch——一个零变更的补丁只会让客户端白下一次。

**两种模式**

| 模式 | 包里有什么 | 用在哪 |
|---|---|---|
| `base` | 这个版本的全部块，自包含 | 首个版本，或重建基线 |
| `delta` | 只有历史版本没发布过的块 | 常规更新；其余块在清单里指向历史 pack |

base 模式下若给了 `--prev-manifest`，新块会被聚到包尾——在线客户端从上一版升级时，缺的块是连续的一段，合并成少数几个 Range 而不是几百个散点。

**`--prev-manifest` 三种写法**

```bash
--prev-manifest ./cdn                                  # 目录：目录里全部清单都是复用来源
--prev-manifest ./cdn/manifest/manifest_v261119.bin    # 单个文件：外加它的祖先链
--prev-manifest 261119                                 # 裸版本号：到 --out 再 --meta-dir 里找
```

裸版本号是给 `build.conf` 用的写法：运维知道的是版本号，手拼 `manifest_v` + 补零 + `.bin` 容易写成 `2611190000` 之类。已存在的路径优先，所以名为 `261119` 的目录仍然可用。

配置文件里裸版本号**不会**被当成相对路径重定位——那样会变成 `<conf 所在目录>/261119`，一个谁也没写过的路径。

**只写紧邻的上一版，历史自己递归**

各版本构成一条**构建链**；`prev-manifest` 只需要指向它的上一环：

```
prev-manifest = 261128      # 261204 的配置里只有这一行
```

打包器会读 `release_v261128.json` 的 `retained_versions`，把 261123、261119 一路拉进来，再把它们各自的 `retained_versions` 继续展开。所以复用来源等于「上一版能看见的全部历史」，不需要在配置里罗列，历史被裁剪时也不用跟着改。

实测：`100 → 101 → 102`，v101 删掉的文件在 v102 原样加回。v102 只写 `prev-manifest = 101`，仍然复用了 v100 才有的那个块。

**分叉时才需要多写**

链是树不是线。两个分支从同一个版本往下走之后，各自的 head 只看得到自己那条链：

```
        101 ─┬─ 102  (a_only)
             └─ 1021 (b_only)
```

从 1021 继续时，只写 `prev-manifest = 1021` 看不到 102 的块；把另一分支的 head 也列上才行：

```
prev-manifest = 1021
prev-manifest = 102
```

实测同一份源：只写自己分支的 head 复用 3 块，两个都写上复用 4 块。

**同一版本开发期反复重打**

`version` 是构建号，不是包名——包名是内容哈希（`pack/<32hex>.bin`），所以重打一个版本**不会**覆盖上一次的包，两者可以同时存在于 CDN 目录。开发期上传前可以反复 `pack`，有两种语义：

| 模式 | 行为 |
|---|---|
| 默认 | 等价于**这次构建的上次产出不存在**：同版本清单不进复用来源 |
| `--reuse-same-version` | 把上次同版本产出当只读 Checkpoint：未变文件走 `.md5.zst` carry-over（不读盘/切块/压缩/加密），已冻结满卷直接复用，未满尾卷照常 Copy-on-Append 滚存；零改动重打直接 0 字节产出 |

两种模式下以下三处都**严格排除**同版本，不会自引用：

- `build_vNNNN.conf` 的 `prev-manifest`
- `auto_patch` 的前驱选择（生成的仍是 `v99 -> v100`，不是 `v100 -> v100`）
- `release_vNNNN.json` 的 `base_version` 与 `retained_versions`

```bash
# 开发期：固定 v100，改几个文件反复重打
casvfs_cli pack --config ./deploy/v100.conf --reuse-same-version
```

开启后若 `--out` 里已有 `manifest/manifest_v0100.bin`，CLI 会自动把它加进复用来源（不必再写 `--prev-manifest 100`）；没有则与首次打包相同。

**只有最新版本可以重打。** `--out` 里已经存在更高版本时，重打低版本会被直接拒绝：

```
Cannot pack v100: v101 already exists in ./cdn and is newer.
```

发布是追加的——`v100 -> v101` 的补丁是针对当时那份 v100 算出来的，`retained_versions` 也承诺 v101 依赖的那些字节还在。事后再换掉 v100 的清单，手里有那个补丁的客户端会拼出两份不同 v100 混合的客户端，而且每个文件各自的摘要都能对上，静默出错。要改历史就是整条链重打；正常发布只能前进。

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

配合 `--prev-manifest` 使用时，若这个摘要与上一版记录的相同，`pack` 就**不读这个文件**——切块、压缩、加密全部跳过，条目直接从上一版清单搬过来。一个没变的文件因此只花一次 stat，而不是一次完整读取。

上一版的摘要来自 pack 自己写在 `--meta-dir`（默认 `--out`）里的 `<manifest>.md5.zst` 旁路文件（读取时兼容旧纯文本 `.md5`）：

```
cdn/manifest/manifest_v0200.bin              清单（上传 CDN）
meta/manifest/manifest_v0200.bin.md5.zst     zstd 压缩摘要旁路，解压后一行 "md5<TAB>path"
```

旁路文件缺失、摘要对不上、文件在上一版里不存在，或者内容变换插件改过内容而调用方没有声明确实没变（`assume-transform-unchanged`）——任一情况都退回正常流程：读、切块、比对。**这个摘要只是加速器，删掉它只会变慢，不会出错。**

`scripts/gen_tag_filelist.py` 会从 `packagelist.txt` 自动带上摘要：

```bash
python3 scripts/gen_tag_filelist.py -i packagelist.txt -o tag.txt --exclude-tags dynamic,download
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

### 3.2 `plan` — 看还缺什么

```bash
casvfs_cli plan --store <dir> --manifest <path|version> [--cdn <dir>] [--verbose] [--json] \
                [--tag T...] [--file P...] [--locked-key-id N...] [--patch <path>...] \
                [--key id:64hex...]
```

只读。打印缺失的块数、字节数、以及合并后的 HTTP Range 情况。

**`--manifest` 可以只写版本号**（如 `--manifest 261204`），CLI 会按 `--config` 里的
`manifest-path` 模板到 `--cdn`（再退到 `--meta-dir`）里找。这样不必手拼
`ver261204/m.bin` 这种布局相关路径。`sync` / `activate` / `verify` 同理。不存在的版本会
报出搜索过的完整路径，而不是只说一句 not found。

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

没有 tag 的文件归入 `core`，所以 `--exclude-tag core` 能排除未分类的文件。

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
casvfs_cli sync --store <dir> --cdn <dir> [--manifest <path>] [--patch <path>...] \
                [--key id:64hex...] [--tag T...] [--file P...] [--locked-key-id N...] \
                [--max-vol N] [--max-gap N] [--max-range N] [--delay ms]
```

**`sync` 只下载，不挂载。** 块落盘、索引更新，当前挂载版本不受影响。挂载是 `activate` 的事。

`--patch` 可以重复，多条会**串成一条链**叠在已挂载版本上：

```bash
casvfs_cli sync --store ./s --cdn ./cdn \
                --patch ./cdn/manifest_patch_v0100_to_v0101_p0001.bin \
                --patch ./cdn/manifest_patch_v0101_to_v0102_p0002.bin --key 0:<hex>
```

链的价值在**只下末端需要的块**：patch1 改过、patch2 又改的文件只按 v102 下载；patch1 加了、patch2 删了的文件一块都不下。断链（`base_version` 接不上）会被拒绝并指出差在哪一步。

`sync --patch` 会顺带切换（patch 链是已挂载版本之上的覆盖层，没有第二个版本可切）；`sync --manifest` 永远不切换，那是 `activate` 的事。

`--delay` 给每个 Range 加人工延迟，用来在本地模拟慢链路、中途 Ctrl+C 观察崩溃恢复。

### 3.4 `activate` — 挂载

```bash
casvfs_cli activate --store <dir> --manifest <path> [--tag T...] [--file P...] [--key id:64hex...]
```

原子替换 `current_manifest.bin`，然后建立文件表。

传了 `--tag` / `--file` 就只校验所选文件就绪；都没传就校验全量。**库本身不检查 store**——「准备好可以挂载了」是宿主的判断（先跑 `plan` 到 `missing_chunks == 0`，或者靠 `is_file_ready` 驱动）。这让「只下 core 就先进游戏」成为可能。

缺块的文件不会消失：能按名字打开，`read_at` 返回错误而不是零值。

### 3.5 `make-patch` — 从两个版本导出热修

```bash
casvfs_cli make-patch --from <manifest_vA.bin> --to <manifest_vB.bin> \
                      --out <dir> --patch <id> --key id:hex... [--max-files N] [--level N]
```

需要**两个版本所有信封的密钥**。产物 `manifest_patch_v<A>_to_v<B>_p<id>.bin`。

patch 只描述「文件表从 A 到 B 的差量」：变了的文件带新块，删掉的文件进墓碑列表。构造算法在 `docs/casvfs_patch_design.md`。

### 3.6 `dump` — 导出明文

```bash
casvfs_cli dump --store <dir> --file <virtual path> [--out <path>]
```

不给 `--out` 就写到 stdout（Windows 上会自动切二进制模式）。完整性在每次 AEAD 开块时逐块验证，所以这里只核对读到的字节数是否等于 `raw_size`。

### 3.7 `ls` — 列出已解锁文件

```bash
casvfs_cli ls --store <dir> [--tag T] [--status]
```

只列当前挂载版本里、密钥齐备因而可读的文件。锁着的信封没有可读的文件表，自然不在列表里。

### 3.8 `gc` — 回收

```bash
casvfs_cli gc --store <dir> [--threshold 0.35] [--max-volumes 3] \
              [--tag T...] [--file P...] [--keep-manifest <path>...] [--key id:hex...]
```

标记-清除-整理。谁的块保活：

| 对象 | 规则 |
|---|---|
| 已挂载版本中匹配过滤条件的文件 | 保活 |
| 未解锁的信封 | 整份保活（解不开，就无从知道宿主愿意失去哪些块） |
| 认证失败的封套 | 整份保活（只限这一封，不连累其他） |
| 仍被打开的文件句柄引用 | 保活 |
| 已应用 patch 的基准版本 | 保活（重启后还要服务它） |
| `--keep-manifest` 指定的清单 | 整份保活（预下载未挂载、留作回滚） |

`--threshold` 是卷的死块比例，超过就整理；`--max-volumes` 限制单次整理的卷数。

### 3.9 `retain` — 哪些 pack 还不能删

```bash
casvfs_cli retain --cdn <dir> [--meta-dir <dir>] [--base-version N] [--verbose]
```

扫目录里的所有 `manifest_v*.bin` 与 `manifest_patch_v*.bin`，按 `(pack_kind, pack_id, vol_id)` 列出仍然引用的 `pack_v*_base_*.bin` / `pack_v*_delta_*.bin` 分卷；没被任何清单引用的孤儿分卷可以删。基线由 `build_vNNNN.conf` 里的 `pack-mode = base` 判定（取最新那个），删除了这些记录的目录会退化成“不设基线”。

patch 的保留不是逐个判断，而是从目录里**最新的 manifest** 往前回溯：

* 遇到断链就停（某版本没有向前的 patch，更早的都到不了最新版）；
* 累计 patch 字节超过目标 manifest 就停（三份补丁加起来等于 90% 的清单，那是更慢的下载）。

停下来之前收集到的都会保留，所以停在旧线上的客户端仍能靠 patch 逐级升上来。
被排除的 patch 会逐条说明原因。

### 3.10 `verify` — 核对 CDN 目录完整性

```bash
casvfs_cli verify --manifest <path> [--cdn <dir>]
```

按清单里每个 `(remote_pack_kind, remote_pack_id, remote_vol_id, remote_offset, comp_len)` 检查对应分卷是否存在、长度是否覆盖。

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

### 首次发布

```bash
casvfs_cli genkey prod-main            # 得到 salt 与 key0
casvfs_cli pack --in ./assets_v1 --out ./cdn --version 261204 --pack-mode base \
                --salt <64hex> --key 0:<64hex>
casvfs_cli verify --manifest ./cdn/manifest_v261204.bin --cdn ./cdn
```

### 客户端首装

```bash
casvfs_cli plan     --store ./s --manifest ./cdn/manifest_v261204.bin --cdn ./cdn
casvfs_cli sync     --store ./s --cdn ./cdn --manifest ./cdn/manifest_v261204.bin --key 0:<hex>
casvfs_cli plan     --store ./s --manifest ./cdn/manifest_v261204.bin   # missing_chunks == 0
casvfs_cli activate --store ./s --manifest ./cdn/manifest_v261204.bin --key 0:<hex>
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
casvfs_cli make-patch --from ./cdn/manifest_v0100.bin --to ./cdn/manifest_v0101.bin \
                      --out ./cdn --patch 1 --key 0:<hex>
casvfs_cli sync --store ./s --cdn ./cdn \
                --patch ./cdn/manifest_patch_v0100_to_v0101_p0001.bin --key 0:<hex>
# patch 直接生效，不需要 activate
casvfs_cli gc   --store ./s --threshold 0.35 --max-volumes 3 --keep-manifest ./cdn/m.bin
```

### 回收

```bash
casvfs_cli retain --cdn ./cdn --verbose     # 哪些 pack 已经没人引用
casvfs_cli gc     --store ./s --tag core    # 只保留 core，回收其余
```

---

## 5. 只读 Seed 层（`--seed`）

商店安装包可以内置一份只读 store（例如用 `sync --tag starter` 预构建的 2 GB 目录），挂到可写
目录**下面**。`plan` / `sync` / `activate` / `gc` / `ls` 都接受 `--seed <dir>`。

```bash
casvfs_cli plan --store ./storage --seed ./seed_store --manifest ./cdn/manifest_v0100.bin
```

好处有两个：

* **首装零拷贝**：seed 里已有的块直接从它读，不往 `storage_dir` 复制任何字节。全新安装甚至不需要
  写卷文件。
* **商店大包覆盖升级**：客户端曾热更到 v105，之后商店装的包内置了 v200——下次启动 seed 版本更高，
  自动改挂 v200，随后 `gc` 把 `storage_dir` 里被 seed 取代的块收回。

规则：

| 情形 | 挂载 |
|---|---|
| `storage` 无清单，seed 有 | seed 的清单（全新安装） |
| 两边都有，seed 版本更高 | seed 的清单，并原子改写 `storage/current_manifest.bin` |
| 两边都有，seed 版本相同或更低 | `storage` 的清单（热更已领先） |
| 两边都没有 | 未挂载，等宿主 `activate` |

**seed 目录只读。** 任何路径都不会向它写入、截断、重命名或删除文件。`local_index.bin` 缺失、
损坏，或它引用的某个 `vol_XXXX.dat` 不存在/被截断，`init()` 直接失败而不是静默忽略——否则客户端
会无声重下整份 seed 的内容。

`gc` 只扫可写层，并且把 seed 已提供的块一律视为可回收：seed 是只读且已挂载的，可写层里的副本
是纯重复。

## 5. 发布运维

**分发按「清单是否可用」分，不按客户端版本分。**

最新一份 delta 清单引用的 pack 都在保留集合里（base 之前的块位置收敛到 base pack，之后的
在各自己的 pack 里），所以**任何版本**的客户端——包括停在 base 之前的——都能直接用它完成增量
更新。宿主不需要 `if client_version < base_version` 这类分流：

```
deliver release_v<latest>.json      # 默认，适用于任何已有内容的客户端
deliver manifest_v<base>.bin        # 全新安装：单包顺序读，ranges 最少
```

只有**去拉早于 base 的旧清单**才会 404——那些清单引用的 pre-base pack 已被 `retain` 删除。

**`verify` 把「pack 缺失」提前到发版时。** `verify --manifest <path> --cdn <dir>` 逐分卷检查
存在性与字节区间覆盖，返回非零就是客户端会遇到的 404。

**salt 变了，一切归零。** `chunk_id` 与 `enc_key` 都由 salt 派生，base 模型的所有收益都建立在
salt 不变之上。轮换 salt 等于重开一条内容线，必须在没有存量客户端时单独处理。
`--allow-salt-change` 存在但不要在正常发版里用。
