# casvfs_cli 使用手册

`casvfs_cli` 是 casvfs 的**端到端测试与运维命令行工具**：不依赖 HTTP 服务器，直读本地 CDN 块包文件即可完成
「打包 → 算差量 → 模拟 Range 下载 → 预发布 → 切版秒开 → 导出校验 → 分卷 GC」的全链路验证。

与 `casvfs_ingest` 的关系：`casvfs_ingest` 只保留生产侧需要的 `pack / inspect / diff-dedup / genkey`，
`casvfs_cli` 在此基础上多了**客户端侧**的 `plan / sync / ls / dump / add-key / activate / gc / rebuild-index`。
两者共用同一套 `src/ingest.cpp` 与 `src/vfs.cpp` 实现，行为一致。

---

## 1. 构建与产物

### MSVC（Windows，推荐）

在 VS 的 "x64 Native Tools Command Prompt" 中，或先 `call vcvars64.bat`：

```bat
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cd /d <repo>
cmake -S . -B build/msvc -A x64 -DCASVFS_USE_ZSTD=OFF
cmake --build build/msvc --config Release --parallel
```

或使用 CMake Preset：

```bat
cmake --preset windows-msvc-x64
cmake --build --preset windows-msvc-x64
```

| 产物 | 位置 | 说明 |
| :--- | :--- | :--- |
| `casvfs_cli.exe` | `build/msvc/Release/` | 全流程测试 / 运维 CLI |
| `casvfs_ingest.exe` | 同上 | 生产侧离线打包 CLI |
| `casvfs_tests.exe` | 同上 | 单元 + 端到端测试（`ctest`） |
| `casvfs.dll` / `casvfs.lib` | 同上 | 动态库 + 导入库 |
| `casvfs_static.lib` | 同上 | 静态库；两个 CLI 都链它，exe 不依赖 dll，可单独拷走 |

### Linux / macOS

```bash
./scripts/build_linux.sh          # 或：make all
./scripts/build_macos.sh
# 产物：build/<platform>/casvfs_cli
```

Windows 上也可直接用 `scripts\build_windows.bat`（要求 `python` 与 `cmake` 已在 PATH，且会额外把产物和头文件复制到 `dist\windows-x64\`）。

> MSVC 注意点：`CMAKE_BUILD_TYPE` 在 Visual Studio 生成器下无效，必须用 `cmake --build ... --config Release`；
> 源码中的中文/路径依赖 `/utf-8`（`CMakeLists.txt` 已为两个库加上，自行用 `cl` 手编时别漏）。

---

## 2. 通用约定

| 约定 | 说明 |
| :--- | :--- |
| **没有 `--help`** | 不带子命令或传未知子命令会打印用法并返回 `1` |
| **退出码** | `0` 成功 / `1` 失败（参数错误、I/O 错误、校验失败、文件锁定），可放心用于 CI |
| **输出流** | 正常结果写 stdout，错误写 stderr；`dump --out -` 时二进制明文也只走 stdout |
| **路径** | `/` 与 `\` 均可；**命令行上的**相对路径按当前工作目录解析，**配置文件里的**相对路径按该配置文件所在目录解析（见 §2「配置文件」） |
| **可重复参数** | `--key`、`--rule`、`--domain-rule`、`--prev-manifest`、`--config` 均可多次出现 |
| **密钥格式** | `<key_id>:<64 位 hex>`，`key_id` 为 `uint32`；`key_id=0` 约定为公共信封 |

### 配置文件（`--config`）

所有命令都接受 `--config <file>`，把一个版本的打包/同步参数固定在文件里，避免几十行命令行和引号地狱。

**位置原则：配置文件属于构建/发布输入，放在工具侧（如 `deploy/casvfs/`），不要放进被打包的资源目录。**

```ini
# deploy/casvfs/common.conf —— 一条内容线共用，salt 只在这里出现一次
salt    = env:CASVFS_SALT          # 也可写 file:./secrets/salt_v2.key 或 64 位 hex
salt-id = 2
key     = 0:env:CASVFS_KEY_PUB     # 基础/公共信封密钥：整条内容线都用
min = 32768
avg = 131072
max = 524288

# deploy/casvfs/v0201.conf —— 一个版本一个文件
include = common.conf

[pack]
in            = ../../assets_v201
delta-out     = ../../cdn
version       = 201
pack-mode     = delta
key           = 20101:env:CASVFS_KEY_EVENT   # 版本专属密钥：放这里，common 不用改
rule          = event/:20101
prev-manifest = ../../cdn          # 传目录：自动收录所有旧版本并补齐到最早基线

[sync]
store    = ../../client_store
cdn      = ../../cdn
manifest = ../../cdn/manifest_v0201.bin
```

| 规则 | 说明 |
| :--- | :--- |
| 语法 | `key = value`；`#` / `;` 整行注释；`[section]` 分节，无节或 `[global]` 对所有命令生效 |
| 键名 | 就是命令行参数去掉 `--`（`pack-mode`、`out`、`prev-manifest`、`max-gap`…）。`pack` 与 `dump` 都用 `out`，但含义不同：`pack --out` 是输出目录，`dump --out` 是导出文件路径 |
| 优先级 | **内置默认 < 配置文件 < 命令行**；标量后者覆盖前者，列表（`key`/`rule`/`prev-manifest`）合并，**同一 `key_id` 以最后出现的为准** |
| 分层建议 | `common.conf` 只放**跨版本不变**的东西（`salt`/`salt-id`/公共 `key` 0/切块参数）；版本专属 `key`、`rule`、`prev-manifest`、`version` 写进 `vNNNN.conf` 的 `[pack]` 段，**加版本时不用改 common** |
| 分节 | 只应用当前命令的节；其它节直接跳过（因此一个文件可同时服务 `pack` 和 `sync`） |
| 嵌套 | `include = other.conf`，路径相对当前文件，深度上限 8，重复 include 去重 |
| 相对路径 | **凡是文件系统路径（`in`/`out`/`delta-out`/`file-list`/`prev-manifest`/`store`/`cdn`/`manifest`/`old`/`new`，以及 `dump` 的 `out`）都相对配置文件所在目录解析**，与启动时的工作目录无关；绝对路径原样保留。虚拟资源路径（`sync`/`dump` 的 `file`）不是文件系统路径，不做转换 |
| 密钥间接引用 | `salt = env:NAME` / `file:PATH`；`key = <id>:env:NAME` / `<id>:file:PATH`。**不要把真实密钥写进提交到仓库的 conf** |
| 布尔参数 | `pending`、`verbose`、`allow-salt-change` 等无值参数写 `= 1/true/yes/on`（`0/false/no/off` 表示不带该参数） |
| 错误处理 | 未知键名、缺值、`[` 不闭合、环境变量缺失、密钥文件读不到 → **报错并给出行号**，不会静默忽略 |

排查利器 `--dump-config`：打印生效链路（文件:行号 → 解析出的参数），密钥会被**脱敏**，可安全贴到 issue/日志：

```
$ casvfs_cli pack --config deploy/casvfs/v0201.conf --dump-config
Effective configuration for 'pack' (lowest -> highest precedence):
  built-in defaults < config entries < command line
  deploy/casvfs/common.conf:1  [global] salt = env:CASVFS_SALT   -> --salt 382b2bd5...2d14
  deploy/casvfs/common.conf:3  [global] key = 0:env:CASVFS_KEY_PUB   -> --key 0:693add2d...2f85
  deploy/casvfs/v0201.conf:3  [pack] in = ../../assets_v201   -> --in ../../assets_v201
  ...
```

注意 `--dump-config` 会把配置展开后打印**然后退出**（不执行命令），适合在 CI 里断言打包口径。

可直接抄的模板在 `tests/cli_fixtures/`（`common.conf` + `v0201.conf`）。

### 密钥模型速览

- `--salt <64hex>`：全局盐 `GlobalSalt`，`K = BLAKE3_Keyed(GlobalSalt, P)`，同一版本内所有块用同一把派生密钥做 ChaCha20-Poly1305（全 0 Nonce，确定性）。
- `--key <id>:<hex>`：信封密钥。清单里每个信封（一组文件条目）独立加密，`aad` 形如 `v201:key20101`，**版本绑定**，跨版本重放解不开。
- `--rule <prefix>:<key_id>`：把虚拟路径前缀匹配到某个信封密钥，**最长前缀胜出**，空前缀为兜底。
- `--domain-rule <prefix>:<key_id>:<64hex>`：同上，但额外混入 DomainSalt 做域隔离。
- `genkey <seed>`：`BLAKE3(seed)` 派生 32 字节密钥，**确定性**——生产上即"固定种子字符串对应固定密钥"，测试可直接硬编码。

### 默认参数

| 参数 | 默认值 | 出处 |
| :--- | :--- | :--- |
| FastCDC `--min / --avg / --max` | 32 KB / 128 KB / 512 KB | `FastCdcConfig` |
| `plan --max-gap` | 64 KB（两块间空隙 ≤ 该值则合并成一个 Range） | `SyncPlanOptions::max_gap_bytes` |
| `plan --max-range` | 4 MB（单个 Range 请求上限） | `SyncPlanOptions::max_range_bytes` |
| `sync --max-vol` | 256 MB | `kDefaultMaxVolumeSize` |
| `gc --threshold` | 0.35（死块占比超过才压缩） | `CasVfs::run_gc` |
| `gc --max-volumes` | 3（单次最多压缩的卷数） | `CasVfs::run_gc` |

> `pack` 与 `diff-dedup` 的 `--min/--avg/--max` 必须一致，否则复用率计算没有可比性。

---

## 3. 命令参考

> 下文均用显式参数描述；任一命令都可改写为 `--config <file>`（见 §2「配置文件」）。

### 3.1 `pack` — 打包输入目录

```
casvfs_cli pack --in <dir> --out <dir> --version <N> --salt <64hex> --key <id>:<64hex>...
               --pack-mode base|delta
               [--salt-id N] [--pack-id N]
               [--rule <prefix>:<key_id>]...
               [--domain-rule <prefix>:<key_id>:<64hex>]...
               [--prev-manifest <path|dir>]...
               [--file-list <path>]
               [--min N] [--avg N] [--max N] [--level N]
```

**两种模式，一个输出目录：**

| 模式 | 产出（均在 `--out`） | 用途 |
| :--- | :--- | :--- |
| `base` | `manifest_vNNNN.bin` + `cdn_pack_vNNNN.bin` + `base.json` | 自包含全量包，同时把自己记为基线（rebase） |
| `delta` | `manifest_vNNNN.bin` + `cdn_pack_vNNNN.bin` | 只装本版新块，清单引用 `--prev-manifest` 里的历史 pack |

两者都输出到同一个 `--out`，不再区分 full/delta 目录。`release_vNNNN.json` 描述的就是
这一份清单 + 一个包：

```json
{ "version": 261204, "mode": "delta", "dir": ".",
  "manifest": "manifest_v261204.bin", "pack_id": 261204,
  "pack": "cdn_pack_v261204.bin", "pack_bytes": 409664, "chunks": 4,
  "base_versions": [261119] }
```

`base` 模式另写 `base.json`（`base_version` / `salt_id` / `chunking` / `manifest` / `pack` /
`pack_bytes` / `chunks`），后续 `delta` 构建与保留期清理都以它为准。

**`base.json` 会截断历史**：目录里存在 `base.json` 时，`--prev-manifest <dir>` 只收录
`version >= base_version` 的历史清单，早于基线的清单被忽略（`base_versions` 也不再列出它们）；
如果显式传一个早于基线的清单文件，会直接报错。这保证「基线删掉的内容」不会被旧 pack 带回来。
没有 `base.json` 的目录行为不变。

> `--delta-out` 仍作为 `--out` 的别名。

| 参数 | 必填 | 说明 |
| :--- | :--- | :--- |
| `--in` | ✔ | 输入资源目录（递归遍历，路径即虚拟路径） |
| `--delta-out` | ✔ | 增量产物目录：`manifest_v%04u.bin` / `cdn_pack_v%04u.bin` + `release_v%04u.json`。旧名 `--out` 仍可用（`dump --out` 是另一个含意） |
| `--version` | ✔ | 版本号，同时写入信封 `aad`（`v201:key0`） |
| `--salt` | ✔ | 64 位 hex 全局盐 |
| `--key` | ✔ | 信封密钥，至少一个 |
| `--salt-id` | | 盐 ID，写入清单头（默认 0） |
| `--pack-id` | | CDN 包编号，默认等于 `--version` |
| `--out` | ✔ | 输出目录（base 与 delta 都是这一个）。清单、包、`release_vNNNN.json`、（base 模式下的）`base.json` 都在这里。`--delta-out` 是旧别名 |
| `--pack-mode` | ✔ | `base`（自包含 + 记录基线）或 `delta`（增量） |
| `--allow-salt-change` | | 允许 `--prev-manifest` 的 `salt_id` 与本次不一致（默认直接报错） |
| `--rule` | | 路径前缀 → 信封密钥 ID；未匹配的走不含 rule 的公共信封 |
| `--domain-rule` | | 同上但启用 DomainSalt 域隔离 |
| `--prev-manifest` | | 上一版清单**文件**或**输出目录**；传目录时自动收录所有旧版本并按 `release_*.json` 的 `base_versions` 补齐到最早基线。见下方「full 包尾部聚类」 |
| `--file-list` | | **严格白名单**：只打包清单里列出的文件，`--in` 退化为解析相对路径的根目录（见下节） |
| `--tags` | | 只打包 Tag 命中的条目（`--tags a,b`，与文件表里的 Tag 名精确匹配）。**需要 `--file-list`** |
| `--tag-prefix` | | 只打包 Tag 以指定字符串开头的条目（`--tag-prefix chapter,voice`） |
| `--exclude-tags` | | 剔除 Tag 命中这些 glob 的条目（`--exclude-tags dynamic,download,anniv*`） |
| `--min/--avg/--max` | | FastCDC 切块参数 |
| `--level` | | 压缩级别（内置 LZ77 使用） |

### 3.1.2 `--file-list`：文件 → Tag 白名单

一行一个文件，可带 Tag 列表；不写 Tag 则归入 `core`：

```text
# deploy/files_v201.txt
ab/ui/login.ab
ab/cfg/main.json   = core
ab/ch3/hd_tex.ab   = chapter_3,hd
audio/jp/vo_01.ab  = voice_jp
```

| 规则 | 说明 |
| :--- | :--- |
| 注释 | 空行、行首 `#` |
| 分隔符 | `路径 = tag1,tag2`。分隔符取**最后一个** `=`；若该 `=` 前没有空白、且右侧含 `/` 或 `.`，则整行按**纯路径**处理（所以 `ab/x=y.ab` 不会被切坏） |
| 严格性 | 只打包列出的文件；未列出的（`.meta`、临时产物等）一律忽略 |
| 出错即失败 | 路径重复、文件不存在、绝对路径、含 `..` → 打包前直接报错，不会产出半个版本 |
| 分隔符归一 | `\` 一律转成 `/`（与虚拟路径的 `generic_string()` 对齐），否则反斜杠写法会静默漏包 |
| 确定性 | 内部按虚拟路径字典序排序后送入打包器 |
| 相对路径 | 写在 `.conf` 里时按该 `.conf` 所在目录解析；命令行传入时按当前目录 |

Tag 存在**信封明文**里（`fmt_ver=3` 的 `tag_table`），所以分片/分类名不会泄露给未持密钥的人；打包时同一 Tag 在信封内只存一次，文件侧只存 2 字节下标。

### 3.1.3 `--tags` / `--tag-prefix` / `--exclude-tags`：按 Tag 选一部分打包

文件表里的 Tag 可以直接用来选条目，不必先手工删行：

```bash
# 只打 core 和 hd 两类
casvfs_cli pack --in ./assets --out ./cdn --version 201 \
    --salt "$SALT" --key "0:$PUB" --pack-mode base \
    --file-list ./tag.txt --tags core,hd

# 剔除单独托管的两类（与 gen_tag_filelist.py 的用法一致）
casvfs_cli pack ... --file-list ./tag.txt --exclude-tags dynamic,download
```

| 规则 | 说明 |
| :--- | :--- |
| 必须配 `--file-list` | Tag 来自文件表的 `<path> = tag,tag` 行；没有白名单时每个文件都归入默认 Tag，过滤没有意义 → **直接报错** |
| 组合 | `--tags` 与 `--tag-prefix` 之间是**或**；两项都不写则等于全选。`--exclude-tags` 最后剔除 |
| 无 Tag 的行 | 按默认 Tag（`core`）参与匹配，所以 `--tags core` 不会漏掉它们 |
| glob | 仅 `--exclude-tags` 支持，`*` 与 `?`（如 `anniv*`） |
| 空结果 | 一条都没命中则报错，不会静默产出空版本 |
| Tag 记录 | 过滤只决定**打哪些文件**，文件在清单里的 Tag 列表维持文件表原样 |

输出会在打包前提示保留了多条：

```
Tag filter kept 2 of 3 listed file(s)
```

`casvfs_ingest pack` 同样支持这三个选项。

`casvfs_ingest pack` 同样支持 `--file-list`。

### 3.1.4 `--shard` / `--profile`：按 tag 组分片出 Root + Sub-Manifest

分片模式把一版内容拆成一份**根清单**加多份**分片清单**。数据块**不拆**：同一条块只写一次，多个分片的计划可以指向同一个偏移。客户端先拿根清单（通常几 KB），再只拉自己订阅的分片清单。

```bash
casvfs_cli pack --in ./assets --out ./cdn --version 261119 --pack-mode base \
    --salt "$SALT" --key "0:$PUB" --file-list ./tag.txt \
    --shard main:main:16 \
    --shard download:download:8 \
    --shard dynamic:dynamic:4 \
    --shard package:*:8 \
    --profile standard:main,download \
    --profile full:main,download,dynamic,package
```

`--shard <group>:<tag,tag|*>:<buckets>`（可重复）：

| 项 | 说明 |
| :--- | :--- |
| `group` | 分片组名，进入 `shard_id` 与信封 AAD，只允许字母、数字、`_ - .` |
| `tag,tag` / `*` | 该组拥有的 tag；`*` 是兜底组（吸收未被前面组命名的所有 tag），**最多一个** |
| `buckets` | 组内桶数，**必须显式固定**：`K == 1` 时 `shard_id` 就是组名，`K > 1` 时为 `<group>_00 .. <group>_(K-1)` |

| 行为 | 说明 |
| :--- | :--- |
| 归属 | 按 `out_tags[0]`（排序后首 tag）匹配**第一个**配置组；同一 tag 被两组声明直接报错 |
| 桶内定位 | `u64_le(BLAKE3(虚拟路径)[0..8]) % K`，与文件内容、文件数无关 |
| 产物体名 | `manifest_vNNNN.root.bin` + `cdn_pack_vNNNN.bin`；**不再写** `manifest_vNNNN.bin` |
| 分片清单位置 | 序列化 → `smart_compress` → **裸字节追加**在 pack 尾部，`shard_chunk_id = BLAKE3(压缩后镜像)` |
| 信封 AAD | `shard:<shard_id>:key<key_id>`，一个（分片, key）一份信封 |
| 私有分片 | `key_id != 0` 的分片在根里强制 `file_count = 0`、`total_raw = 0` |
| 空分片 | 没有文件的桶不出现在根里；`--profile` 展开组时自动跳过它们 |
| delta 复用 | 新算出的 `shard_chunk_id` 与上一版相同时，**直接沿用旧位置**，不重复写入本次 pack |
| 确定性 | 同输入同配置两次打包，根清单与 pack **字节一致** |

> **锁的边界必须和分片边界重合。** 一片分片只能带一把信封密钥，所以 `rule` 覆盖到的文件如果和未加锁的文件落在同一片里，打包会直接失败：
>
> ```
> Pack failed: Shard 'main_00' would contain files of two envelope keys (0 and 20101);
>              split it by tag or adjust the envelope rules
> ```
>
> 正确做法是给预发布内容**单独一组、单桶**，让它天然独占整片。分组目前只能按 tag，所以前提是这批内容的 tag 没有散到别的目录里去：
>
> ```bash
> --shard ghost:ghost:1          # 1563 个文件全住在 i6/activity/ghost/ 一个目录
> --rule  i6/activity/ghost/:20101
> ```
>
> 如果内容打的是 `main` 这类通用 tag、散在成千上万个目录里，就没法用 tag 圈出来，此时按目录上锁和按 tag 分片无法同时成立——`--shard` 还没有按路径分组的语法。

`--profile <name>:<group|shard,...>`（可重复）：把分片打包成一个可整体订阅的集合。组名展开成该组的所有已发布分片；**直接写 `shard_id` 时该分片必须存在**（拼错即报错）。

汇总会多两行：

```
  Root:            ./cdn/manifest_v261119.root.bin
  Shards:          4
  Shard Bytes:     1968
```

`verify` 与 `retain` 都支持根清单，并穿透两层（根里的分片位置 + 分片内计划的 pack 引用）；详见 §3.13 / §3.14。

`pack` 会在 **stderr** 上实时显示进度，结束后再打印汇总：

```
  Chunking    42%  8400/20000 files  2.1 GB / 5.0 GB  ab/ui/login.ab
  Sealing envelopes 5.0 GB in 20000 files...
```

| 行为 | 说明 |
| :--- | :--- |
| 终端（TTY） | 原地刷新同一行（`\r`），完成后换行再打汇总 |
| stderr 被重定向 | 每 10% 打一行，不写控制字符，适合 CI 日志 |
| stdout | **不受影响**，可以继续 `\| grep` / `\| jq` |
| `CASVFS_PROGRESS` | `always` / `never` 强制开关（MSYS 伪终端下，原生 Windows 程序看到的 stderr 是管道，自动检测不到 TTY） |

`casvfs_ingest pack` 同样输出进度。

**full 包尾部聚类（配合 `--prev-manifest`）**：

`--pack-mode base` 传入 `--prev-manifest` 时，`pack` 会把
**上一版已有的块排在前段、相对上一版新增的块集中排到文件尾段**。这样同一份自包含全量包同时兼顾两种客户端：

* 新安装：从头到尾顺序拉取单文件，零碎片；
* 在线老玩家（上一版 → 本版）：缺少的块全部落在末尾一整段连续区间，HTTP Range 数量与单独下 delta 包持平。

聚类只参照**最新一份**历史清单，不新增任何选项，也不产生对旧包的运行时依赖——
`release_vXXXX.json` 依然只描述自包含的 full 产物。不传 `--prev-manifest` 时输出字节与未聚类版本完全一致。

```bash
# 新 Epoch 基线：把相对上一版的新块聚到尾部
casvfs_cli pack --in ./assets_v200 --delta-out ./cdn/v200 --version 200 \
                --pack-mode base --salt "$SALT" --key "0:$PUB" \
                --prev-manifest ./cdn/history
```

### 3.1.1 两种模式与发布索引

一次 `pack` 只产出一份清单 + 一个包，全部落在 `--out`：

| 模式 | 清单的 `download_plan` | 包的体积 | 客户端 | 额外产物 |
| :--- | :--- | :--- | :--- | :--- |
| `base` | 本版**全部**块，只引用自己的包 | ≈ 整个项目 | 全新安装；也是老客户端遇到窗口被裁剪时的兜底 | `base.json`（记录基线） |
| `delta` | 本版块 + 从 `--prev-manifest` 复用的历史块（指向历史 pack） | 只有本版新块 | 已有任意版本内容的客户端 | — |

两种模式的产物**同名同结构**（`manifest_vNNNN.bin` + `cdn_pack_vNNNN.bin`），区别只在
`download_plan` 是否引用历史 pack，所以客户端代码完全一样。

关键性质：

- **salt 必须稳定**：salt 变 → `enc_key`/`chunk_id` 全变 → 复用归零。`--prev-manifest` 的
  `salt_id` 与本次不符时默认报错，确需轮换加 `--allow-salt-change`。
- **老客户端不需要特殊路由**：`plan`/`sync` 用本地 chunk 索引过滤，delta 清单对任何版本都完整
  —— 缺的块要么在 base 包里，要么在窗口内某个 pack 里。只有去下载**已删除的 pack** 才会失败。
- **清理依据**：`base.json` + `release_vNNNN.json` 的 `base_versions` 列出「本清单还依赖哪些历史
  pack」。保留这些、删掉更早的；被删的 pack 对应的客户端版本需要走 `base` 包。
- 发布顺序：**先传 pack → 再传 manifest → 最后传 `release_vNNNN.json`**（索引即上线开关）。
  切 `base` 时 `base.json` 随 `release_vNNNN.json` 一起最后传。

输出样例（`base`）：

```
Pack succeeded (codec=builtin-lz77, mode=base)
  Release Index:   ./cdn/release_v261119.json
  Base Index:      ./cdn/base.json
  Manifest:        ./cdn/manifest_v261119.bin
  Pack:            ./cdn/cdn_pack_v261119.bin
  Files:           6
  Raw Bytes:       1228800
  Total Chunks:    11
  Raw Fallbacks:   11
  Pack Chunks:     11
  Pack Bytes:      1228976
  Reused Chunks:   0
```

输出样例（`delta`）：

```
Pack succeeded (codec=builtin-lz77, mode=delta)
  Release Index:   ./cdn/release_v261204.json
  Manifest:        ./cdn/manifest_v261204.bin
  Pack:            ./cdn/cdn_pack_v261204.bin
  Files:           7
  Raw Bytes:       1433600
  Total Chunks:    13
  Raw Fallbacks:   13
  Pack Chunks:     4
  Pack Bytes:      409664
  Reused Chunks:   9
  Delta Pack Refs: v261119 v261204
```

`Delta Pack Refs` 列出这份清单还依赖的历史 pack —— 判断「哪些 CDN 文件还不能删」的直接依据。

发布索引：

```json
{
  "version": 261204,
  "mode": "delta",
  "salt_id": 1,
  "chunking": {"min": 32768, "avg": 131072, "max": 524288},
  "dir": ".",
  "manifest": "manifest_v261204.bin",
  "pack_id": 261204,
  "pack": "cdn_pack_v261204.bin",
  "pack_bytes": 409664,
  "chunks": 4,
  "base_versions": [261119]
}
```

`base` 模式的索引没有 `base_versions`（它不依赖任何历史），并额外产出 `base.json`：

```json
{
  "base_version": 261119,
  "salt_id": 1,
  "chunking": {"min": 32768, "avg": 131072, "max": 524288},
  "manifest": "manifest_v261119.bin",
  "pack_id": 261119,
  "pack": "cdn_pack_v261119.bin",
  "pack_bytes": 1228976,
  "chunks": 11
}
```

`Raw Fallbacks` 表示压缩后体积 ≥ 原体积而回退 Raw 的块数（随机/已压缩数据很常见，属正常行为）。
CDN 包比原始数据大的那点差额就是每块 44 字节帧头 + 元数据开销。

### 3.2 `plan` — 生成差量下载计划

```
casvfs_cli plan --store <dir> --manifest <path> [--tag <t>]... [--file <path>]...
                [--key <id>:<64hex>]... [--max-gap N] [--max-range N] [--verbose] [--json]
```

只读语义，但**会在 `--store` 不存在时初始化它**（`vfs.init()` 的副作用）。纯只读场景请用 `inspect` / `diff-dedup`。

```
Download Plan (target v201, local v100)
  Local Store:          ./client_store (5 chunks indexed)
  Manifest Chunks:      8
  Already Cached:       3
  Missing Chunks:       5 (210089 B)
  Merged HTTP Ranges:   1 (total 210089 B including gaps)
  [0] cdn_pack_v0201.bin  bytes=0-210088 (210089 B, 5 chunks)
```

- `--verbose`：逐块打印 `chunk=BLAKE3 off=<远端偏移> len=<压缩后长度>`。
- `--json`：输出机器可读计划（`target_version / local_version / filtered / missing_chunks / missing_bytes / merged_ranges / range_transfer_bytes / ranges[]`），供客户端或 CI 直接消费。
- `range_transfer_bytes` 是**含空隙**的实际传输量，`missing_bytes` 是纯块负载量，二者差值即合并策略的代价。

**`--tag` / `--file`**（可重复，取并集）：只规划匹配文件所需的块。两个前提：
1. **必须带 `--key`**（或该 store 的 keyring 里已有对应密钥）。未解锁信封没有可读文件表，按 Tag/路径筛选根本看不到它，会得到"0 块"；CLI 在"筛选为空且没有任何已解锁文件"时会打印显式告警，避免把缺 key 误读成"无需下载"。
2. 不带 `--tag/--file` 时是**全量**计划：直接读公开的 `download_plan`，**不需要密钥**，也会覆盖仍锁着的私有信封里已预下载的块。

**分片 release（`manifest_vNNNN.root.bin`）**：计划分两半，因为第二半要靠第一半算出来。

```
Root v500: 2 of 4 shard(s) selected
  main_00  manifest: MISSING (238 B)
  main_01  manifest: MISSING (240 B)
Shard payloads missing: 478 B to fetch before the data plan can be computed
```

选中哪些分片由**本地订阅**决定（`shard.tags ∩ subscribed_tags`）；没有命中时直接报错而不是给一个空计划：

```
No shard of v500 matches the subscription; subscribe a tag first
```

分片清单都到位后，同一命令会按每个分片自己的 `download_plan` 汇总缺失块与 Range，`--json` 输出 `{version, shards, missing_bytes, ranges}`。

### 3.3 `sync` — 模拟 Range 下载并提交

```
casvfs_cli sync --store <dir> --cdn <dir> --manifest <path>
             [--key <id>:<64hex>]... [--activate] [--tag <t>]... [--file <path>]...
             [--no-pin] [--max-gap N] [--max-range N] [--max-vol N] [--delay ms]
```

按 plan 生成的 Range 切片，从 `<cdn>/cdn_pack_vXXXX.bin` 直接读区间（等价 HTTP Range GET），校验后三段式提交。

| 参数 | 说明 |
| :--- | :--- |
| `--key` | 追加到本地 keyring 并**持久化**（`keyring.bin`） |
| `--tag` / `--file` | 只下载匹配文件（并集）。与 `plan` 相同的限制：需要密钥才能按 Tag/路径匹配 |
| `--no-pin` | 关闭 `--file` 的自动 pin（见下） |
| `--activate` | 下完立刻切换版本（旧的一步式行为）。**不加时只下载不切换** |
| `--pending` | 历史上用于"预下载"，现在已是默认；显式写上还能阻止首次安装的自动激活 |
| `--max-vol` | 落盘分卷大小上限，用于验证多卷/GC 场景 |
| `--delay` | **人为延迟**：每个 Range 前 sleep N 毫秒（0..600000）。用于模拟弱网、放大中断窗口做崩溃/续传测试 |

**`--file` 会自动 pin**：按路径下载的文件在块提交成功后会写入 `pinned_files`（`subscriptions.bin`），
因为块提交与 `activate` 是两步——`activate` 会消费掉保护这批块的 pending 清单，
而一个既未订阅 Tag 又未 pin 的文件会被下一次 `gc` 当成无用数据回收，尽管调用方明确要它。
pin 发生在提交之后，所以下载/校验失败不会留下僵尸 pin 卡住后续激活预检。
不需要这个保护时加 `--no-pin`（例如调用方自己管理 pin，或只是临时看一眼）。

> `--tag` 不会替你订阅。指定一个当前**未订阅**的 Tag 时，块会正常下载，但下次 `gc` 会回收它们；
> `sync` 会额外打印一行提示，告诉你需要 `subscribe --tag <T>`。

**两阶段默认**：`sync` 只负责把块落到本地并登记 pending 清单，**不切换版本**——
这样「版本已经切过去、key 还没发下来」这种所有 gated 文件突然消失的状态就不会出现。
切换由显式的 `activate` 完成：

```bash
sync     --store ./s --cdn ./cdn/history --manifest m_v261204.bin --key 0:$PUB   # 只下块
add-key  --store ./s --key 20101:<hex>                                          # 先把 key 备好
activate --store ./s --version 261204                                           # 再切版本
```

需要一步到位时加 `--activate`。预下载期间 GC 会通过 pending 清单保护这些块，
重启后也能继续；`gc --clear-pending` 可显式丢弃。

**分片 release**：`sync` 对根清单走三步——拉分片清单 → 算数据计划 → 提交数据——然后才激活。
分片清单本身也是块（`shard_chunk_id = BLAKE3(压缩镜像)`），所以同样走校验后才落盘：

```
Shard manifests: 2 fetched, 478 B
Sync succeeded (root v500)
  Ranges Fetched:        2 (14032 B read from local CDN)
  Active Version:        v500
  Unlocked Files:        2
```

两个限制：`--pending` 对分片 release 还不支持（一个 pending 文件只能描述一份清单，
只登记一部分分片会让 GC 回收其余部分）；需要 `--activate` 或全新安装。

**例外：全新安装会自动激活。** store 还没有任何生效版本时（`current_version()==0`），
没有「旧版本」需要保护，`sync` 会直接切过去并打印 `Mode: activated (first install)`；
否则新客户端会下完全部块却读到空文件表（`exit 0`，看起来像装坏了）。
要装完后先不生效（例如还想先做完整性检查），显式加 `--pending`。

> `sync --activate` 不登记 pending 清单：如果这次没有任何块要下载，它什么也不会落盘。
> 默认路径（登记 pending）在这一点上更安全，崩在中间也能从 pending 清单恢复。

`--delay` 用途示例：

```bash
# 28 个 Range x 300ms ≈ 慢 8.4s，便于中途 Ctrl+C / kill 观察状态
casvfs_cli sync --store ./s --cdn ./cdn --manifest m.bin --delay 300
# 先在 3 秒内被打断，验证 pending 清单已落盘、当前版本未受影响
casvfs_cli sync --store ./s --cdn ./cdn --manifest m.bin --delay 1000   # 默认就不切版本
```

注意 `--delay` 是**每个 Range 一次**的固定延迟（不是每块），所以它对“请求数”敏感；配合 `--max-range` 调小可以人为制造大量请求。

输出样例：

```
Sync succeeded (manifest v201)
  Ranges Fetched:        1 (210089 B read from local CDN)
  Chunks Committed:      5 (210089 B ciphertext)
  Total Indexed Chunks:  10
  Mode:                  pending (pre-download; run activate to switch)
  Active Version:        v261119          # 仍是旧版本
  Unlocked Files:        33527
  Simulated Latency:     300 ms/range x 1 (transfer took 402 ms)   # 仅在 --delay > 0 时出现
```

任意块的 `BLAKE3(ciphertext)` 与清单不符 → 整体提交失败并返回 `1`（不会留下半成品）。

### 3.4 `ls` — 列出已解锁文件

```
casvfs_cli ls --store <dir> [--key <id>:<64hex>]... [--tag <t>] [--status]
```

```
Store: ./client_store (active v201, indexed chunks=10, unlocked files=4)
  Subscribed:       chapter_1, core
  ab/scene_01.ab  (300000 B, 2 chunks, blake3=28d370afefada128...)
  config.json  (9 B, 1 chunks, blake3=24030c539ac27bac...)
```

只列出**密钥可解**的文件；索引里块齐了但信封锁着就不显示。

| 参数 | 说明 |
| :--- | :--- |
| `--tag <t>` | 只列属于该 Tag 的文件（未打 Tag 的文件按 `core` 计） |
| `--status` | 每行附加 `[READY]` 或 `[MISSING <N> B]`。就绪是**按文件**判断的：订阅了但同步被打断的文件仍会显示 `MISSING` |

### 3.4.1 `subscribe` / `unsubscribe` / `pin` / `unpin` — 订阅与保护

```
casvfs_cli subscribe   --store <dir> --tag <t>...
casvfs_cli unsubscribe --store <dir> --tag <t>...
casvfs_cli pin         --store <dir> --file <virtual_path>...
casvfs_cli unpin       --store <dir> --file <virtual_path>...
```

订阅集合持久化在 `<store>/subscriptions.bin`，是**激活预检、下载计划与 GC 的唯一真值**：

- `subscribe` 之后，命中该 Tag 的文件成为"必须存在"，`activate` 会为它们做完整性预检；
- `unsubscribe` 之后这些块可被 `gc` 回收（**共享块**因仍被其它订阅 Tag 标活而保留）；
- `unsubscribe core` 被拒绝（返回码 1）：一个不保护任何内容的安装会导致 GC 回收仍在列表里的资源；
- `pin` 的文件**优先级高于 Tag**：即使 Tag 被退订，在 `unpin` 之前仍受 GC 保护；
- 所有操作幂等；写盘失败时内存与磁盘都不变（`subscriptions.bin` 损坏会让 `init()` 直接失败，删掉该文件即可恢复为默认订阅 `{core}`）。

### 3.5 `dump` — 导出明文并校验

```
casvfs_cli dump --store <dir> --file <virtual_path> --out <dest|-> [--key ...]...
```

- `--out <path>`：原子重命名落盘，成功后打印整文件 BLAKE3。
- `--out -`：明文流式写 stdout（128 KB 分块），适合管道；期间同样做整文件 BLAKE3 校验。

```
Dumped "ab/scene_01.ab" -> ./dumped_scene_01.ab (300000 B, 2 chunks, BLAKE3=28d370af... OK)
```

失败（路径不存在 / 信封锁定 / 读取出错 / 哈希不符）→ `1`。

### 3.6 `add-key` — 下发信封密钥

```
casvfs_cli add-key --store <dir> --key <id>:<64hex> [--key ...]
```

```
Added 1 key(s) to ./client_store (unlocked files now: 5)
```

这是"开服后才下发 32B 活动密钥、零下载秒开"的关键一步：`activate` 只切版本，能否读到文件取决于 keyring。

### 3.6.1 `remove-key` — 回收信封密钥

```
casvfs_cli remove-key --store <dir> --key-id <u32> [--key-id ...]
casvfs_cli remove-key --store <dir> --key <id>:<64hex>   # 直接粘贴 add-key 的参数（hex 被忽略）
```

```
Removed 1 key(s) from ./client_store (unlocked files now: 4)
  Remaining keys: 0
```

| 行为 | 说明 |
| :--- | :--- |
| 立即生效 | 受该信封保护的文件从文件表消失（`ls`/`dump` 立刻回到锁定态），块数据和已打开的句柄不受影响 |
| 持久化 | 同步改写 `keyring.bin`；**删到一把不剩时直接删除该文件**，"没有密钥"只有一个表示 |
| 幂等 | 删除不存在的 key_id 返回 `0`，适合写进清理脚本无脑重复执行 |
| 失败语义 | `keyring.bin` 写失败 → 返回 `1`，内存与磁盘**都没变**（可重试） |

典型用法：活动结束后让客户端丢掉那把临时密钥（`key_id=20101`），下次热更的版本若不需该 key，客户端就不再需要它。

> 会话级密钥（不落盘）：C ABI 用 `casvfs_add_key_ex(engine, id, key, 0)` 添加，它**不会**被任何后续 `save`/`add_key` 写入 `keyring.bin`；进程退出即失效，重启后需宿主重新下发。

### 3.7 `activate` — 仅切换版本

```
casvfs_cli activate --store <dir> (--version <N> | --manifest <path>)
```

`--version N` 接续 `sync` 的两阶段流程：直接读 `sync` 登记的
`<store>/pending_manifests/pending_vN.bin`，不需要手工拼内部路径；激活成功后该
pending 文件会被自动消费掉。

> 因为清单在激活时就被消费了，`--version` 只能切到**预先下载过**的版本。
> 回退（以及切到任何没有 pending 文件的旧版本）只能用 `--manifest <path>`。

```
Activated manifest v201 (unlocked files: 4)
```

**不需要任何密钥**，不下载任何字节。切换时会把旧清单写入 `rollback_manifest.bin` 以支持无损回迁。

### 3.8 `gc` — Mark-Sweep-Compact 回收

```
casvfs_cli gc --store <dir> [--threshold 0.35] [--max-volumes 3] [--clear-pending]
```

```
GC completed:
  Volumes Scanned:   1
  Volumes Deleted:   0
  Volumes Compacted: 1
  Bytes Relocated:   560489
  Bytes Reclaimed:   680618
  Indexed Chunks:    8
```

存活集合 = `current_manifest` 中**被订阅 Tag 或 pin 命中的已解锁文件**的块 + 当前清单里**任何已解锁文件都没有引用到的块**（即仍锁着的信封，等密钥到位）+ `rollback_manifest` + 所有 `pending_manifests` + 打开中句柄的快照。
死块占比 100% 的卷直接删盘；超过 `--threshold` 的卷搬迁存活块（单次最多 `--max-volumes` 个）。
`--clear-pending` 先清空预下载清单再回收。

因此「退订后回收」需要两步：先 `unsubscribe --tag <t>`，再 `gc`。共享块因为仍被 `core`（或其它仍订阅的 Tag）标活而保留；正在读取的句柄（`open()` 未释放）也会让对应块留在存活集合里，直到句柄关闭。

### 3.9 `rebuild-index` — 重建内存索引

```
casvfs_cli rebuild-index --store <dir>
```

```
Rebuilt local_index.bin (10 chunks recovered)
```

扫描所有 `vol_XXXX.dat` 的 44 字节定长帧头恢复索引；用于 `local_index.bin` 丢失/损坏，
或损坏尾帧被截断后的自愈验证。

### 3.10 `inspect` — 查看清单 / 解信封

```
casvfs_cli inspect --manifest <path> [--key <id>:<64hex>]...
```

```
Manifest v201 (salt_id=1, fmt_ver=2)
  download_plan entries: 8
  envelopes:             2
  Envelope key_id=0 aad="v201:key0" plain_bytes=747 cipher_bytes=766 [UNLOCKED: 4 files]
    - ab/scene_01.ab (300000 B, 2 chunks)
    ...
  Envelope key_id=20101 aad="v201:key20101" plain_bytes=240 cipher_bytes=259 [UNLOCKED: 1 files]
    - event/boss_201.ab (60000 B, 2 chunks)
```

不需要 store，用于排查"为什么某个文件是锁的"：看 `aad` 的版本绑定和 `[LOCKED]` / `[DECRYPT FAILED]` 标记。
`plain_bytes` / `cipher_bytes` 是信封在 AEAD 边界内的压缩前后体积（`fmt_ver=2` 起信封先压缩再加密）；
只有 `fmt_ver=2` 的清单能被读取，v1 清单会被当作"版本不兼容"拒收。

`inspect` 期望的 AAD 由清单自身的 `version` + `key_id` 推导，而不是直接采信信封里写的 `aad`：
把旧版本信封嫁接到新清单时，这里会打印 `[AAD MISMATCH: expected "vNNNN:keyN"]`，
与 `CasVfs` 运行期的拒收行为一致（否则工具会说 `[UNLOCKED]`，运行期却读不到）。

### 3.11 `diff-dedup` — 纯算复用率

```
casvfs_cli diff-dedup --old <dir> --new <dir> [--min N] [--avg N] [--max N]
```

```
FastCDC Reuse Analysis:
  Old Chunks:       5
  New Chunks:       8
  Shared Chunks:    3
  Chunk Reuse Rate: 37.5%
  Byte Reuse Rate:  62.499%
```

不落盘、不需要密钥，用于评估改资源配置后的真实增量收益。

### 3.12 `genkey` — 派生 32B 密钥

```bash
casvfs_cli genkey "ProdGlobalSalt_v1"
# → 5eb9889e254a90032c2f1e91e2e295dcb8b54a9b39edde1fb239d1c2d9c477af
```

BLAKE3(seed)，同 seed 恒定输出。

### 3.13 `verify` — 发布前确认清单可用

```bash
casvfs_cli verify --manifest ./cdn/manifest_v0201.bin [--cdn ./cdn]
```

对清单 `download_plan` 里出现的每个 `remote_pack_id`，检查对应 `cdn_pack_vXXXX.bin` 是否存在、
是否覆盖计划指向的字节区间（`offset + comp_len <= 文件大小`）。`--cdn` 缺省为该清单所在目录。

```
Manifest v201: 5 chunks across 2 pack(s) in ./cdn
  ok       cdn_pack_v0201.bin  (4 chunks, 600.1 KB)
  ok       cdn_pack_v0202.bin  (1 chunks, 150.0 KB)
verify OK
```

三类问题都会让退出码变成 `1`：

| 标记 | 含义 |
| :--- | :--- |
| `MISSING` | 清单引用的 pack 不在目录里（最常见：裁保留期时删多了） |
| `TRUNCATED` | pack 存在但比计划指向的末尾短（上传被截断、或清单与包不配套） |
| `UNREADABLE` | `stat` 失败（权限 / 文件被占用） |

只读，不解密数据块（那是 `dump` 的事），可以放心在发版流水线里跑。

**分片 release（`manifest_vNNNN.root.bin`）会穿透两层**：先按 `root.shards[].remote_pack_id` 记录第一层，
再把每个分片镜像从 pack 里读出来、校验 `BLAKE3(镜像) == shard_chunk_id`、解压后按其 `download_plan`
记录第二层。所以 delta 版里“未改动分片仍指向历史 pack”这种情况不会被误判成可删。任何一个分片
读不出或哈希不对，`verify` 直接失败而不是只报第一层。

```
Root v101: 4 shard(s), 2 pack(s) in ./cdn
  ok       cdn_pack_v0100.bin  (11 chunks, 3 shard(s), 60.7 KB)
  ok       cdn_pack_v0101.bin  (1 chunks, 1 shard(s), 5.5 KB)
verify OK
```

### 3.14 `retain` — 列出可安全删除的历史 pack

```bash
casvfs_cli retain --cdn ./cdn [--verbose]
```

读取 `base.json` 与目录里所有 `manifest_v*.bin`（含分片的 `manifest_vNNNN.root.bin`），算出**还被引用**的 pack 集合，剩下的即可删。

```
Base: v200  (manifest_v0200.bin -> cdn_pack_v0200.bin)

Must keep (2, 750.1 KB):
  cdn_pack_v0200.bin   (base pack)  600.1 KB
  cdn_pack_v0201.bin  150.0 KB
Deletable, nothing references them (2, 750.1 KB):
  cdn_pack_v0100.bin .. cdn_pack_v0101.bin
```

规则：

1. 起点是 `base.json` 的 `base_version`；没有 `base.json` 时退回目录里最老的清单；
2. 只统计 `version >= 起点` 的清单——base 之前的历史已经折进 base 包，不再单独需要它们的 pack；
3. 并上 `base.json` 的 `pack`（base 包既是 delta 客户端取基线块的地方，也是全新安装的入口）；
4. 分片 release 会穿透到每个子清单里的 `download_plan`，所以“只在第二层被引用的历史 pack”也会进 Must keep；
5. `base.json` 里分片基线用 `root` 而不是 `manifest`（`manifest` 在分片模式下为空）。只要它指的
   文件不存在或读不出，`retain` 就拒绝分类，不会误报“全可删”。

`--verbose` 展开范围、并给每个 pack 标注「被哪些版本用到」。引用中的 pack 缺失同样返回 `1`
（并打印 `MISSING`），所以 `retain` 也能当一道健康检查。

**只读**：不会删除任何文件，输出供人工或发布脚本核对后执行。

---


### 3.15 `profile` / `prefetch` — 按命名模式订阅、私有分片预取

```bash
casvfs_cli profile  --manifest ./cdn/manifest_v261119.root.bin --list
casvfs_cli profile  --store ./s --manifest ./cdn/manifest_v261119.root.bin --name standard
casvfs_cli prefetch --store ./s [--shard <id>]... [--clear]
```

`--list` 打印 Root 定义的模式，以及每个模式展开后的 tag 集合：

```
minimal: main  -> tags: main
standard: main hd  -> tags: hd main
full: main hd rest  -> tags: hd main pet
```

`--name` 把该模式所含分片的 **tag 并集**（强制含默认 tag `core`）写入订阅，**保留已 pin 的文件**：

```
Profile 'standard' applied; subscription is now: core hd main
```

订阅仍然是唯一真值，之后照样可以 `subscribe --tag` / `unsubscribe --tag` 微调。未定义的模式名是参数错误，不会被当成写入失败。

`prefetch` 维护"密钥到达前先下载"的私有分片清单（存 `subscriptions.bin`，重启后仍在）：

```
$ casvfs_cli prefetch --store ./s --shard event_201
Prefetch: event_201
$ casvfs_cli prefetch --store ./s
Prefetch: event_201
```

只有 `key_id != 0` 的分片会被预取计划采纳（`plan_prefetch_shards`），公开分片走正常订阅流程；
GC 会标活预取分片的镜像与其整份 `download_plan`，所以预取到的内容不会被回收。

## 4. 端到端实战脚本

以下脚本在 MSVC 构建的 `casvfs_cli.exe` 上完整验证过（bash；Windows cmd 下把 `$CLI` 换成完整 exe 路径、`$VAR` 换成实际 hex 即可）。

先准备一份配置（等价于下面所有显式参数；`--config` 与显式参数可混用，显式参数优先）：

```ini
# deploy/casvfs/common.conf —— 整条内容线共用，加新版本时不用改
salt    = env:CASVFS_SALT
salt-id = 1
key     = 0:env:CASVFS_KEY_PUB

# deploy/casvfs/v0100.conf
include = common.conf
[pack]
in = ../../assets_v100
delta-out = ../../cdn_out
version = 100

# deploy/casvfs/v0201.conf —— 只写这一版特有的东西
include = common.conf
[pack]
in = ../../assets_v201
delta-out = ../../cdn_out
version = 201
key = 20101:env:CASVFS_KEY_EVENT     # 活动密钥只属于这一版
rule = event/:20101
prev-manifest = ../../cdn_out
```

```bash
CLI=./build/msvc/Release/casvfs_cli.exe
SALT=$($CLI genkey "ProdGlobalSalt_v1")
PUB=$($CLI genkey "PublicEnvelopeKey_0")
EVT=$($CLI genkey "ReleaseKey_20101")

# ① 打包 v100（也可：export CASVFS_SALT/CASVFS_KEY_PUB/CASVFS_KEY_EVENT && $CLI pack --config deploy/casvfs/v0100.conf）
$CLI pack --in ./assets_v100 --out ./cdn_out --version 100 --salt "$SALT" --key "0:$PUB"

# ② 算差量（可加 --json 给客户端用）
$CLI plan --store ./client_store --manifest ./cdn_out/manifest_v0100.bin

# ③ 下载（全新 store 会自动激活；已有版本时只下块，见 ⑦）
$CLI sync --store ./client_store --cdn ./cdn_out \
  --manifest ./cdn_out/manifest_v0100.bin --key "0:$PUB"

# ④ 查看 / 导出
$CLI ls --store ./client_store
$CLI dump --store ./client_store --file ab/scene_01.ab --out ./dumped_scene_01.ab

# ⑤ 打包 v201：复用 v100 历史块，event/ 放进 20101 预发布信封
#    传目录而不是单文件：自动收录全部历史版本（按 release_*.json 补齐到最早基线）
$CLI pack --in ./assets_v201 --out ./cdn_out --version 201 --salt "$SALT" \
  --key "0:$PUB" --key "20101:$EVT" --rule "event/:20101" \
  --prev-manifest ./cdn_out
$CLI inspect --manifest ./cdn_out/manifest_v0201.bin --key "0:$PUB" --key "20101:$EVT"

$CLI plan --store ./client_store --manifest ./cdn_out/manifest_v0201.bin
$CLI sync --store ./client_store --cdn ./cdn_out \
  --manifest ./cdn_out/manifest_v0201.bin          # 只下载，不切版本
$CLI gc   --store ./client_store                    # pending 清单保护这批块

# ⑦ 开服切换 + 下发活动密钥（零下载秒开）
$CLI add-key  --store ./client_store --key "20101:$EVT"   # 先给 key
$CLI activate --store ./client_store --version 201        # 再切版本
$CLI dump     --store ./client_store --file event/boss_201.ab --out ./boss.ab   # 已解锁
$CLI activate --store ./client_store --manifest ./cdn_out/manifest_v0201.bin  # 也可用路径

# ⑦b 活动结束（新版本已把内容落回公共信封）：回收临时密钥
$CLI remove-key --store ./client_store --key-id 20101

# ⑧ 分卷 / 索引自愈 / 真回收
$CLI sync --store ./client_store2 --cdn ./cdn_out \
  --manifest ./cdn_out/manifest_v0201.bin --max-vol 250000
rm -f client_store/local_index.bin && $CLI rebuild-index --store ./client_store
$CLI gc --store ./client_store --threshold 0.1
```

---

## 5. 客户端 store 目录布局

```
client_store/
├── local_index.bin          内存索引快照（magic "CIDX" v1，可 rebuild-index 重建）
├── vol_0001.dat             只追加分卷，上限 max_volume_size（默认 256MB）
├── vol_0002.dat             ...
├── current_manifest.bin     当前生效清单（GC 存活根）
├── rollback_manifest.bin    上一版清单（支持无损回迁，同时是 GC 存活根）
├── pending_manifests/       预下载清单（GC 存活根；pending 模式下写入）
├── subscriptions.bin        订阅集合（magic "CSUB" v1：tags + pinned + prefetch，尾部 CRC32）
└── keyring.bin              已下发的信封密钥
```

每块帧头固定 44 字节：`Magic 4B | ChunkID 32B | CompLen 4B | CRC32 4B`。

---

## 6. 设计约束与常见坑

1. **`sync` 默认不切版本，`activate` 才切（首次安装除外）**
   下载完只登记 pending 清单；要立即生效就加 `--activate`，否则手动 `activate --version N`。
   预下载的块在 pending 期间受 GC 保护，重启不丢。唯一例外是 store 还没有生效版本
   （全新安装）：此时没有旧版本要保护，`sync` 会直接激活，否则新客户端下完全部块也读不到文件。

2. **切了版本却没有 key → 那些文件“消失”，而不是“读旧版本”**
   `sync` 不带 `--key`（也没 `add-key`）时，该信封里的文件根本不会进入文件表：`open()` 返回 null、
   `ls` 不列、`dump` 报 `not found (or envelope locked)`。块仍在本地（rollback 保护），
   想拿旧内容只能 `activate --manifest` 回退版本。**正确顺序是：先 `add-key`，再 `activate`。**
   （哪个路径属于哪个信封，用 `inspect` 看每个信封的 `aad` 与文件列表。）

3. **`activate` 本身不需要密钥**
   它只切版本、写 rollback，是否可见取决于 keyring。

4. **`activate` 会拒绝块不全的版本**
   目标清单 `download_plan` 里任何一个块不在本地，切换就失败并保持原版本与 pending 清单不动
   （否则会切到一个读出来全是 `-1` 的版本，和库存损坏无法区分）。典型来源是 `sync` 中途失败或被打断——
   重新跑一次 `sync` 补齐即可。`download_plan` 为空的清单不做这项检查。

5. **`init()` 读不到清单就是失败，且此后 GC 拒绝运行**
   `current_manifest.bin` / `rollback_manifest.bin` / `pending_manifests/*.bin` 只要「存在但读不了」
   （文件锁、权限、被截断），`init()` 返回 false。此时内存里的存活集合是不完整的，
   照常 GC 会把磁盘仍在引用的块回收掉，所以即使调用方忽略返回值，GC 也会空转不做事。

6. **GC 刚 activate 完回收不掉是设计如此**
   存活集合包含 `rollback_manifest`（上一版），所以旧块仍被保护。要真正回收：再激活一个版本（rollback 前移）
   **且** 死块占比超过 `--threshold`。实测：死块占比 17.6% 时默认阈值 `0.35` 下 `Bytes Reclaimed: 0`，加 `--threshold 0.1` 才压缩生效。

7. **`--rule` 是字符串前缀匹配，不是目录匹配**
   `event/` 能覆盖 `event/` 下所有文件；写 `event/boss_2` 会同时匹配 `event/boss_201.ab` 和 `event/boss_202.ab`。最长前缀胜出，空前缀为兜底。

8. **`pack` 与 `diff-dedup` 的切块参数必须一致**
   否则同一份数据会切出不同块，复用率结论无效。

9. **`plan` 会初始化不存在的 `--store`**
   它是唯一有写副作用的"只读"命令；纯排查请用 `inspect` / `diff-dedup`。

10. **默认零依赖 LZ77，数据压不动就回退 Raw**
   想用 Zstd 需 `-DCASVFS_USE_ZSTD=ON` 并保证能找到 `zstd.h` / `zstd.lib`；`pack` 首行会打印 `codec=` 与 `Active codec`，确认实际生效的编解码器。

11. **`tests/test_durability.cpp` 只在 Linux 构建**
    它靠 `-Wl,--wrap=fsync` 注入故障，MSVC 下不会编；Windows 的原子替换竞争由 `casvfs_tests` 中的 `test_windows_atomic_replace_contention` 覆盖。

12. **`plan/sync --tag/--file` 需要密钥，全量不需要**
    未解锁信封没有可读文件表，按 Tag/路径匹配不到它；不带筛选时读的是公开 `download_plan`，无需密钥。

13. **`activate` 只预检「订阅命中」的块**
    未订阅的可选 Tag 允许缺失（这正是按 Tag 首次安装的前提）；仍锁着的信封不做预检——它们的文件本来就不可见，等密钥到位后再补齐。这一点与旧版「`download_plan` 必须全齐」不同。

14. **`subscriptions.bin` 损坏会让 `init()` 失败**
    这是有意的：静默退回 `{core}` 会让下一次 GC 回收掉玩家已下载的可选包。恢复方式是删掉该文件后重新打开（订阅重置为 `{core}`，宿主再重新同步订阅集合）。

---

## 7. 排错速查

| 现象 | 原因 / 处理 |
| :--- | :--- |
| `Missing required arguments (--in, --out, --salt, --key)` | `pack` 缺参数 |
| `Failed to load manifest: <path>` | 清单路径错 / 文件被截断 |
| `Invalid --salt (expected 64 hex)` | 盐不是 64 位 hex |
| `Failed to open local CDN pack: <path>` | `--cdn` 目录里没有对应的 `cdn_pack_vXXXX.bin` |
| `Short read from CDN pack ... at range a-b` | CDN 包被截断，或 `--manifest` 与包不配套 |
| `Failed to verify/commit downloaded chunks` | 块 `BLAKE3` / `CRC32` 不符：密钥或清单不匹配、包被篡改 |
| `Virtual file not found (or envelope locked)` | 路径拼错，或信封未解锁（用 `inspect` 看 `[LOCKED]`） |
| `Integrity check failed for <vpath>` | 导出后整文件 `BLAKE3` 与清单不符（`dump --out -` 路径） |
| `Failed to persist keyring.bin` | 目录不可写 / 沙箱权限限制 |
| GC `Bytes Reclaimed: 0` | 见「常见坑」第 3 条：rollback 保护或死块占比未达阈值；退订场景还要确认没有打开中的句柄 |
| `plan` 报 `Missing Chunks: 0` 但 `sync` 仍在下载 | 用了 `--tag/--file` 却没带 `--key`：筛选看不到锁着的信封（CLI 会打印 warning） |
| `Cannot unsubscribe tag: core` | 默认 Tag 不允许退订，见 §3.4.1 |
| `Failed to initialize local store` 且目录里有 `subscriptions.bin` | 该文件损坏/被截断，删掉后重新打开即可恢复默认订阅 |
| `Failed to load manifest` 且清单来自老版本 | 只接受当前 `fmt_ver`；v1/v2 清单会被拒收 |
