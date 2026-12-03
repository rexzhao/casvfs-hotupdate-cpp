# CASVFS 三阶段演进开发方案：Manifest 瘦身 → 文件 Tag 按需下载 → 分片 Sub-Manifest

本文档基于 `casvfs-hotupdate-cpp` 当前实现（`main` 分支 `401e6a7`）与《FastCDC + CAS 游戏热更新系统完整设计方案》，结合真实 `libcasvfs.a` 线格式实测与三轮评审收口，按 **Step 1（Manifest 瘦身）→ Step 2（文件 Tag / 按需下载 / 模式 B GC）→ Step 3（Root + Sub-Manifest 分片与固定下载模式）** 规划实施。

## 0. 已锁定的核心原则与安全边界

### 0.0 硬不变量：加密只决定「能否解析」，不决定「能否传输/校验/清理」

**禁令：`download_plan` 永远明文，不得移入 AEAD 信封。**

| 阶段 | 依赖密钥？ | 实现依据 |
| :--- | :--- | :--- |
| 读 `download_plan`、算 Range | **否** | 私有分片的 Sub-Manifest 里 plan 是明文；`shard_id` / `tags` / `key_id` 也公开 |
| 校验块 | **否** | `chunk_id = BLAKE3(密文)`；分片镜像 `shard_chunk_id = BLAKE3(压缩镜像)`，`verify` 全程不碰信封 |
| GC 标活 | **否** | 只读 plan 的 `chunk_id` 与 `shard_chunk_id`；含打不开信封的分片保留**整片 plan** |
| 解析 / 可见性 | **是** | 文件名、文件数（`file_count=0`）、明文体积（`total_raw=0`）、每块 `enc_key` |

三条工程能力直接建立在这条边界上，破坏它就同时破坏三者：

1. **无密钥静默预下载**：`prefetch --shard X` 在活动密钥下发前把整片拉完，密钥一到即秒开；
2. **无密钥完整性校验**：CDN 与商店机房里没有密钥，仍能验证 42 GB 包没有传坏；
3. **无密钥 GC 保护**：清理只按 plan 标活，不要求客户端持有任何密钥。

**安全上不需要把 plan 藏起来**：块本身是收敛加密的密文，`chunk_id = BLAKE3(ciphertext)` 不泄露文件名、明文内容或块密钥。把 plan 移入信封不会增加内容保密性，只会让上面三条能力全部失效——所以这是**必须写死的反模式**，不是可选优化。

> 推论：按 tag / 路径**筛选**私有分片的内容仍需密钥（客户端无法知道锁着的分片里有哪些文件名），这是「枚举」依赖密钥，不是「传输」依赖密钥。私有内容的按需下载走整片 `prefetch`。

| 维度 | 最终结论 | 说明 |
| :--- | :--- | :--- |
| **兼容策略** | **不保留 v1 清单兼容** | 干净升级格式（旧格式直接拒收，不支持灰度回退至 v1 客户端），消除双分支解析包袱；`activate` 遇到旧格式清单返回明确版本不兼容提示 |
| **存储兼容边界** | **本地分卷与索引零改动** | `vol_XXXX.dat`（44B 帧头）、`local_index.bin`、`keyring.bin` 与三段式崩溃安全提交保持不变 |
| **默认 Tag** | **`core`** | 未指定 Tag（或回调返回空列表）的文件默认归入 `core`，客户端默认订阅 `{"core"}` |
| **打包 Tag 来源** | **C++ API 回调 + CLI 独立白名单文件** | 库层提供 `TagResolver` 回调与 `include_files` 白名单；CLI 提供独立解析的 `--file-list` 清单，**严格只打包列出的文件** |
| **加密文件 Tag 与分片路由可见性（已知公开风险）** | **允许对外公开分片名（`shard_id`）、路由 `tags`、`key_id` 及不透明 `download_plan`** | 支持客户端离线按固定模式（Profile）路由及在未持活动密钥前静默预下载；**已知并接受的风险**：CDN 上任何人都可下载各分片的 Sub-Manifest 压缩载荷（含公开 `download_plan` 与加密 `envelopes` 密文）并看到 `shard_id`/`tags` 分类名（与当前 v1 清单同等级暴露）；**严格保护的内容**：私有分片的文件名（`virtual_path`）、文件数（`file_count=0`）、明文体积（`total_raw=0`）、分块拼装关系与每块 `enc_key` 仍全部锁在 AEAD 信封内 |
| **GC 模式与单一真值** | **模式 B（`subscriptions.bin` 为唯一真值）** | 本地原子持久化 `subscriptions.bin`（`subscribed_tags` + `pinned_files`）；Step 3 的 `profile` 选择会展开并写入 `subscribed_tags`，运行期、激活预检与 GC 统一只认 `subscriptions.bin` |

---

## Step 1：Manifest 瘦身（`kManifestFmtVer = 2`）

### 1.1 每块逐字节拆解与真实 `libcasvfs.a` 实测体积对比

以 **20,000 文件 / 80,000 块（平均 4 块/文件，平均路径 29B，高熵随机 `chunk_id`/`enc_key`/`file_hash`）** 使用当前仓库编译出的 `libcasvfs.a`（内置 `builtin-lz77`）及 zlib L3 参考值精确复测，逐字段拆解如下。

> **基准口径**：以下两张表的“未压缩 / `builtin-lz77`”数值分别对应两种格式版本，引用时不可混用 ——
> * **Step 1 = `fmt_ver = 2`（无 `tag_table`、`FileEntry` 无 Tag 字段）**：`108.0 B/块`，较 v1 `−27.0%`；`builtin-lz77` 实测 **`98.5 B/块`**；
> * **Step 2/3 = `fmt_ver = 3`（单 Tag/文件，未压缩 `+1.0 B/块`，即 `109.0 B/块`，较 v1 `−26.4%`）**：其“压缩后”数值尚未实测 —— Tag 字段是 0/1/2 量级的短整数，`builtin-lz77` 未必能完全吸收，标称净增 `≤ 0.5 B/块`，因此下表 `builtin-lz77` / Zstd 两列的 `98.5 B` / `95.3 B` **仅代表 Step 1（`fmt_ver=2`）**，Step 2 需在实装后重新测量，不得直接沿用。
>
> 压缩列里 zlib L3 与 Zstd 在整数序列上的压缩率并不相同，它只作 `-DCASVFS_USE_ZSTD=ON` 的参考，不作为验收依据；验收以默认 `builtin-lz77` 为准。
>
> **Step 1 实装后的真实测量（`casvfs_cli pack`，8,090 块 / 2,000 文件，内置 `builtin-lz77`）**：v1 清单模型 **1,195,683 B（147.8 B/块）** → v2（`fmt_ver=2`）实测 **802,897 B（99.2 B/块）**，**整体 −32.9%**；其中信封明文从 807,294 B 降到 483,694 B（**−40.1%**，与 `41 B/81 B` 的字段削减一致），`builtin-lz77` 在随机块上只再压缩 14.3%（整数/路径字段可压，`enc_key`/`chunk_id`/`file_hash` 压不动），与“每块高熵下界 ≈ 72 B”的结论一致。逐块绝对值随块熵与文件数略有浮动，所以本表的“压缩后”列是基准样本的估算值，验收以“未压缩 ≥ 25% / 压缩后 ≥ 30%”两条下界为准。
>
> **Step 2 实装后的同基准复测（`fmt_ver=3`，同样 8,090 块 / 2,000 文件）**：**806,329 B（99.7 B/块，相对 v1 −32.6%）**。Tag 表在每块上约 `+0.5 B`（每文件 `+2B` 计数 + 每块 `+2B` Tag 下标，部分被压缩吸收），与 §2.1 的估算一致。

| 字段来源 | 代码位置 | v1（81B ref） | Step 1（`fmt_ver=2`，无 tag）未压缩 | Step 2（`fmt_ver=3`，+1 tag/文件）未压缩 | `builtin-lz77` 实测（默认） | Zstd/zlib L3 参考（`-DCASVFS_USE_ZSTD=ON`） |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `download_plan` | `src/manifest.cpp:256-261` | 48.0 B | 48.0 B | 48.0 B | 48.0 B | 48.0 B |
| `ChunkRef.chunk_id` | `src/manifest.cpp:155` | 32.0 B | **4.0 B**（`plan_index`） | **4.0 B**（`plan_index`） | ~3.0 B | ~2.0 B |
| `ChunkRef.enc_key` | `src/manifest.cpp:156` | 32.0 B | 32.0 B | 32.0 B | 32.0 B | 32.0 B |
| `ChunkRef.raw_offset` | `src/manifest.cpp:157` | 8.0 B | **0 B**（累加还原） | **0 B** | **0 B** | **0 B** |
| `ChunkRef.raw_len` + `flags` | `src/manifest.cpp:158,160` | 5.0 B | 5.0 B | 5.0 B | ~2.2 B | ~1.5 B |
| `ChunkRef.comp_len` | `src/manifest.cpp:159` | 4.0 B | **0 B**（查 plan 回填） | **0 B** | **0 B** | **0 B** |
| `FileEntry` 头均摊（4 块/文件） | `src/manifest.cpp:150-153` | 19.0 B | 19.0 B | 19.0 B | ~13.3 B | ~11.8 B |
| `FileEntry` Tag 字段均摊（`u16+u16×1`） | Step 2 新增 | 0 B | 0 B | **+1.0 B** | 实测待定（估算 ≤ 0.5 B，暂由整行取整吸收） | 估算 ≤ 0.5 B |
| 清单与信封固定头（整清单） | `manifest.cpp:250-268` | 69 B（~0.001 B/块） | 74 B（~0.001 B/块） | 74 B + tag_table（~0.002 B/块） | ~0.002 B/块 | ~0.002 B/块 |
| **合计（每块）** | — | **148.0 B/块** | **108.0 B/块（−27.0%）** | **109.0 B/块（−26.4%）** | **98.5 B/块（−33.5% / −33.4%）** | **95.3 B/块（−35.6%，仅参考）** |

不同规模项目体积对照（基准：128KB/块、4 块/文件、29B 路径；Step 3 分片按默认 `builtin-lz77` 98.5 B/块估算；单位按十进制 `1 MB = 10^6 B`）：

| 项目规模 | 块数 / 文件数 | v1 清单 | Step 1 `fmt_ver=2` 未压缩（108 B/块） | Step 2 `fmt_ver=3` 未压缩（109 B/块） | `builtin-lz77`（98.5 B/块） | Zstd 参考（95.3 B/块） | Step 3 单分片热更（5,000 块分片） |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1 GB** | 8,000 / 2,000 | 1.18 MB | 0.86 MB | 0.87 MB | **0.79 MB** | 0.76 MB | ~100–250 KB |
| **5 GB** | 40,000 / 10,000 | 5.92 MB | 4.32 MB | 4.36 MB | **3.94 MB** | 3.81 MB | ~250–500 KB |
| **10 GB** | 80,000 / 20,000 | 11.84 MB | 8.64 MB | 8.72 MB | **7.88 MB** | 7.62 MB | ~300–500 KB |
| **20 GB** | 160,000 / 40,000 | 23.68 MB | 17.28 MB | 17.44 MB | **15.76 MB** | 15.25 MB | **~0.49 MB**（`改动块数 × ~98.5B`） |

### 1.2 Step 1 线格式定义（`kManifestFmtVer = 2`）

```text
Header:
  magic          : u32 = 0x464E4D43 ("CMNF")
  fmt_ver        : u32 = 2          // 仅接受 2，v1 直接返回 false
  version        : u32
  salt_id        : u32

DownloadPlan:
  dp_count       : u32
  entries[dp_count]:                // 每条 48B
    chunk_id       : [u8; 32]
    remote_pack_id : u32
    remote_offset  : u64
    comp_len       : u32

Envelopes:
  env_count      : u32
  envelopes[env_count]:
    key_id         : u32
    aad            : String
    plain_flags    : u8             // 由 smart_compress().flags 写入（bit0=压缩, bits1..2=codec）
    plain_raw_len  : u32            // 解压前强制校验：kMinEnvelopePlainBytes(4, 空信封 file_count=0) <= plain_raw_len <= kMaxEnvelopePlainBytes(256MB)
    cipher_blob_len: u32
    cipher_blob    : [u8; cipher_blob_len]  // 12B nonce + AEAD(payload, aad) + 16B tag
```

信封解密并按 `plain_flags` 解压后的明文结构（Step 1）：

```text
FileEntries:
  file_count     : u32
  files[file_count]:
    virtual_path   : String
    raw_size       : u64
    file_hash      : [u8; 32]
    chunk_count    : u32
    chunks[chunk_count]:            // 每条 41B（原 81B）
      plan_index   : u32            // 严格校验 < download_plan.size()
      enc_key      : [u8; 32]
      raw_len      : u32
      flags        : u8
```

### 1.3 API 签名变更、确定性与调用点清单

* **`manifest.hpp` / `manifest.cpp` 签名变更**：
  * `seal_envelope(key_id, aad, key, entries, download_plan, compression_level)`：建立 `chunk_id -> plan_index` 映射（缺失引用直接失败），序列化后调用 `smart_compress`，并将返回的 `cr.flags` 与 `plain.size()` 直接写入返回结构体 `ManifestEnvelope.plain_flags` / `plain_raw_len`，随后 AEAD 加密。
  * `open_envelope(env, key, expected_aad, download_plan, out_entries)`：**`expected_aad` 作为必传参数**（先校验 `env.aad == expected_aad`，再校验 `kMinEnvelopePlainBytes <= plain_raw_len <= kMaxEnvelopePlainBytes`），同时统一覆盖 Step 1/2（`"v<version>:key<key_id>"`）与 Step 3（`"shard:<shard_id>:key<key_id>"`）。
  * **构建确定性不变量**：`download_plan` 严格按“文件字典序（Ordinal）+ 文件内块序首次出现”追加，配合确定性 `smart_compress` 与确定性 synthetic nonce，保证相同输入 + 相同 codec 下两次打包字节 100% 一致。
  * **确定性单测拆成两段**：Step 1 只覆盖“相同输入两次打包字节 100% 一致”（`run_ingest` 现有路径）；“乱序 `include_files` 输入结果一致”依赖 Step 2 的白名单入口，在该步实装后补测，不在 Step 1 的验收范围内。
* **需同步更新的文件与调用点**：
  * 核心与 CLI：`include/casvfs/types.hpp`、`include/casvfs/manifest.hpp`、`src/manifest.cpp`、`src/ingest.cpp`、`src/vfs.cpp`、`tools/casvfs_cli.cpp`、`tools/casvfs_ingest.cpp`。
  * 测试与文档：`tests/test_casvfs.cpp`（抽 `make_test_manifest()` 统一替换 9 处手工构造点）、`tests/test_cli_config.cpp`、`docs/casvfs_cli.md`、`tests/README.md`。
* **Step 1 验收标准**：
  * 单条 `ChunkRef` 线格式严格为 `41 B`（较 v1 减少 `40 B/块`）；在基准样本（4 块/文件、29B 路径）下，`fmt_ver=2` 未压缩体积减少 **≥ 25%**（实测 −27.0%），开启默认 `builtin-lz77` 压缩后减少 **≥ 30%**（实测 −33.5%）；**以上两条只针对 Step 1（无 Tag 字段），Step 2 的 `fmt_ver=3` 基准为 109 B/块（−26.4%），不复用本组验收数字**；
  * 相同输入两次打包字节 100% 一致（乱序 `include_files` 的复现性测试随 Step 2 白名单入口一并补测）；
  * 越界 `plan_index`、`plain_raw_len < 4` 或 `> 256MB`、空信封（`file_count = 0, plain_raw_len = 4`）正常解析、`sum(raw_len) != raw_size`、AAD 不匹配及旧 `fmt_ver == 1` 清单均准确处理。

---

## Step 2：文件 Tag、按需同步与模式 B 可选包 GC（`kManifestFmtVer = 3`）

> **实装状态：已完成。** 本节描述的 `tag_table`、`TagResolver`/`--file-list`、`SyncFilter` 与就绪度查询、`subscriptions.bin` 与模式 B GC、C ABI/Unity 绑定均已落地，并由 `tests/test_casvfs.cpp` 的 `test_manifest_v3_wire_format`、`test_tag_whitelist_packing`、`test_tag_filtered_sync_and_readiness`、`test_subscription_gc` 覆盖。
>
> 两处实装时的补充约束（评审时的空白，已写入代码）：
> 1. **GC 的存活集合不能直接用 `file_table_` 全量标活**：`file_snapshots_` 里同时存在「当前表中」与「已被版本切换挤出」的条目。当前表中的条目已由订阅判定处理，只有 `use_count() > 2`（存在打开的句柄）时才额外标活——这正是「退订瞬间正在播放的流不断裂」的实现方式；已挤出表的条目仍按全量标活，保护旧版本句柄。
> 2. **`plan --tag/--file` 必须带 `--key`**：未解锁信封没有可读文件表，因此按 Tag/路径筛选无法命中；CLI 在「筛选命中为空且 target 清单没有任何可解锁信封」时会打印显式告警（判定用的是 target 的 `key_id` 集合，不是本地已激活版本），避免把缺 key 误读成「无需下载」。
> 3. **订阅变更必须是「单临界区的读-改-写」**：`mutate_subscriptions()` 在 `update_mu_` 内完成「读取当前集合 → 应用修改 → 无变化早退 → 原子落盘 → 更新内存」。先快照、后抢锁的写法会让并发的 `subscribe_tag` 互相覆盖（后提交者整份覆盖前者，内存与 `subscriptions.bin` 同时丢失）。
> 4. **白名单路径先校验后归一化**：`normalize_vpath()` 会剥掉前导 `/`，因此绝对路径必须在归一化**之前**拒收，并逐个 `path` component 拦截 `..`；`file_list` 还会把 `\` 统一成 `/`，否则反斜杠写法在 `tag_resolver` 里查不到而静默漏包。

### 2.1 清单格式递增至 `fmt_ver = 3`

`kManifestFmtVer` 递增为 `3`（不保留 v2 兼容）。`ChunkRef` 仍严格保持 **41 B** 不变；仅在信封明文头部加入 `tag_table`，并在每个 `FileEntry` 的 `file_hash` 之后、`chunk_count` 之前追加 `file_tag_count(u16) + tag_indices[u16]`（每文件 `+2B + 2B × k`，单 Tag 均摊 `+1.0 B/块` 未压缩；`builtin-lz77` 压缩后的净增为**估算值 ≤ 0.5 B/块**，需在 Step 2 实装后用 `tests/test_casvfs.cpp` 的样本实测确认，不得直接假定为 0）：

```text
TagTable:
  tag_count      : u16
  tags[tag_count]: String           // 仅包含本信封/分片实际用到的 Tag，字典序去重

FileEntry (fmt_ver = 3):
  virtual_path   : String
  raw_size       : u64
  file_hash      : [u8; 32]
  file_tag_count : u16              // 新增：位于 file_hash 之后
  tag_indices    : [u16; file_tag_count]  // 严格校验 < tag_count
  chunk_count    : u32
  chunks[chunk_count]: ...          // 仍为 41B/块
```

### 2.2 离线打包：C++ 回调 API 与 CLI 独立白名单文件

1. **C++ 库 API（`include/casvfs/ingest.hpp`）**：

```cpp
// 返回 true 表示纳入本次打包并写入 out_tags（有序去重，空列表回退 default_tag）；
// 返回 false 表示排除该文件，不参与切块与打包。
using TagResolver = std::function<bool(const std::string& virtual_path,
                                       std::vector<std::string>& out_tags)>;

struct IngestOptions {
    // ... 保留现有字段 ...
    // 可选：显式文件白名单（相对 input_dir 的规范化虚拟路径）。
    // 非空时跳过递归目录扫描，以 include_files 作为候选输入集（缺失/越界/重复即报错）；
    // include_files ⊆ tag_resolver 的输入：若同时设置了 tag_resolver，返回 false 即排除。
    std::vector<std::string> include_files;
    // 可选：动态决定文件是否纳入及所属 Tag；未设置时全部纳入文件默认赋予 default_tag。
    TagResolver              tag_resolver;
    std::string              default_tag = "core";
};
```

2. **CLI 独立文件清单（`--file-list <path>` / `.conf` 中 `file-list = ...`）**：
   * 使用**独立的行解析器**（不经过 `cli_cfg::expand`）：空行与行首 `#` 为注释；`<virtual_path>`（无 `=` 默认 `core`）或 `<virtual_path> = tag1,tag2,...`（从最后一个 `=` 切分并 `trim`）；在 `.conf` 中相对路径按 `.conf` 所在目录解析。
   * **严格白名单语义**：`--in` 仅作根目录，**严格只打包清单中列出的文件**；缺失、重复或含 `..`/绝对路径直接报错；内部按 `virtual_path` 字典序（Ordinal）排序送入 `run_ingest()`。

```text
# deploy/files_v201.txt
ab/ui/login.ab
ab/cfg/main.json   = core
ab/ch1/scene_01.ab = chapter_1
ab/ch3/hd_tex.ab   = chapter_3,hd
audio/zh/vo_01.ab  = voice_zh
audio/jp/vo_01.ab  = voice_jp
```

### 2.3 运行时按 Tag / 单文件同步与 `compute_missing_chunks` 语义矩阵

```cpp
struct SyncFilter {
    // OR（并集）语义：命中任一 tag 即纳入（如 {"core", "voice_zh"} = core ∪ voice_zh）。
    std::vector<std::string> tags;
    std::vector<std::string> virtual_paths; // 显式单文件列表（与 tags 取并集）
    bool include_all_when_empty = true;     // tags 与 virtual_paths 均为空时的行为
};
```

**`compute_missing_chunks(target_manifest, filter)` 完整语义矩阵**：

| `tags` | `virtual_paths` | `include_all_when_empty` | 已解锁信封中的块 | 未解锁信封中的块 | 说明 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 空 | 空 | `true` | 全部纳入 | **全部纳入**（走公开 `download_plan`） | 兼容现有全量同步与**静默预下载**（Step 3 对私有分片 Sub-Manifest 即走此路径） |
| 空 | 空 | `false` | 不纳入 | 不纳入 | 返回空列表 `{}`（避免误把“筛选集为空”当全量下载） |
| 非空 | 空 | 任意 | 仅命中 `tags` 的文件块 | **不纳入**（单体清单中未解锁信封看不到 Tag） | 按 Tag 增量同步；私有分片预下载在 Step 3 通过 Root 路由后走首行 |
| 空 | 非空 | 任意 | 仅命中 `virtual_paths` 的文件块 | **不纳入**（看不到文件名） | 单文件按需补齐 |
| 非空 | 非空 | 任意 | 命中 `tags` ∪ `virtual_paths` 的文件块 | **不纳入** | Tag + 单文件并集同步 |

> 注意矩阵第 3~5 行：**未解锁信封里的块一律不按 Tag 纳入**，即使客户端已持有该信封密钥也一样。因此分片模式下**私有分片不走 Tag 粒度同步，只走第 1 行的整片预下载**（见 §3.1“私有分片预下载策略”），避免 `is_file_ready` 与 `compute_missing_chunks` 在“已解锁 + 按 Tag 请求”时给出相反结论。

* **纯内存查询 API**：`is_file_ready(vpath)`、`file_missing_bytes(vpath)`、`file_tags(vpath)`、`list_files_by_tag(tag)` 复杂度为 `O(file.chunks.size())` 内存 HashMap 查找（无磁盘 I/O），**仅可见当前已解锁信封中的文件**（未解锁返回 `false` / `0` / 空列表）。
* **CLI `ls --tag <t> --status` 语义**：列出当前已解锁信封中命中该 Tag 的文件；带 `--status` 时每行附加 `[READY]` 或 `[MISSING <N> B]`。
* **激活预检适配**：`activate_manifest_locked()` 改为校验已解锁信封中命中当前 `subscribed_tags`（含 `core`）及 `pinned_files` 的全部块均已在本地；未订阅的可选 Tag 块允许缺失。
* **C ABI 与 Unity 同步补齐**：在 `casvfs_c.h`、`src/casvfs_c.cpp` 与 `bindings/unity/CasChunkStream.cs` 中同步暴露 `casvfs_is_file_ready`、`casvfs_file_missing_bytes`、`casvfs_plan_ranges_filtered` 及订阅管理接口。

### 2.4 模式 B：订阅持久化与可选包卸载 GC

1. **持久化（`storage_dir/subscriptions.bin`）**：
   * 格式：Magic `"CSUB"` + `fmt_ver=1` + `subscribed_tags[]` + `pinned_files[]` + `prefetch_shards[]`（Step 3 启用，Step 2 写入空数组以保持格式固定）+ 尾部 `CRC32`。
   * 写入沿用 `VolumeStore::atomic_write_file()` + `update_mu_` 串行保护；文件不存在时默认内存订阅 `{"core"}`。
   * **损坏处理与恢复入口**：`subscriptions.bin` 属于可重建状态，但为防止损坏时静默退化导致 GC 误删已下载的可选包，`init()` 遇到损坏/不可读仍按硬失败处理（置 `init_failed_ = true` 返回 `false`）；恢复入口为删除 `subscriptions.bin` 后重新 `init()`（重置为 `{"core"}`）。
   * **优先级语义**：`unsubscribe_tag("core")` 拒绝返回 `false`；`pinned_files` 优先级高于 `unsubscribe_tag`（被 pin 的单文件在 `unpin_file` 前仍由 GC 标活；若其块尚未下载，`is_file_ready` 仍如实返回 `false`）。
2. **GC 联合标记（`CasVfs::run_gc()`）**：
   * `current_manifest_` 已解锁信封中命中 `subscribed_tags` 或 `pinned_files` 的文件块；
   * `current_manifest_` 中**尚未解锁的私有信封**兜底块（按公开 `download_plan` 中未被任何已解锁信封独占的块保护）；
   * `rollback_manifest_`、`pending_manifests_`、`runtime_mount_diverged_` 盘面 roots 及 `file_snapshots_`（打开中句柄）。

---

## Step 3：Root + Sub-Manifest 分片与固定下载模式（Profile）

### 3.1 公开 Tag 路由的安全模型与风险声明

* **每个 Sub-Manifest 是一份标准的 `fmt_ver = 3` Manifest**：
  * 公开区：该分片独有的不透明 `download_plan`。
  * 加密区：该分片的 `envelopes[]`（`key_id = 0` 或活动密钥 `key_id != 0`；文件名、文件数、体积、拼装与 `enc_key` 全部锁在 AEAD 信封内）。
  * Sub-Manifest 经 `smart_compress` 后写入 **`cdn_pack_vXXXX.bin` 的独立分片段**（`IngestOptions.shard_mode = by-tag` 时，`pack-mode` 先生成常规 delta/full 包，再追加一个 `shard_pack_id = pack_id` 的段；若与常规包同 id，分片段落在文件尾部且仅由 `RootManifest` 引用），以 `shard_chunk_id = BLAKE3(sub_manifest_payload)` 存入本地 `VolumeStore`。具体落点必须在 Step 3 实施时以 `IngestReport` 新增字段（`shard_pack_path` / `shard_pack_id`）定稿并写回 `release_vXXXX.json`，不得依赖隐式约定。
* **`file_count` / `total_raw` 的填写规则（防误填）**：**仅 `key_id != 0` 的私有分片填 0**（不暴露文件数与明文体积）；`key_id == 0` 的公开分片**照常填写真实值**，供客户端在模式选择界面展示分片体积与拉取进度，若也填 0 会让摘要信息全部丢失。
* **`RootManifest`（`manifest_vXXXX.root.bin`，通常 < 32KB）**：

```text
RootManifest (Magic = "CRMN", fmt_ver = 1):
  version        : u32              // 全局版本号（CasVfs::current_version() 返回此值）
  salt_id        : u32
  profiles[]     : {
    name         : String           // 固定下载模式，如 "minimal" / "standard" / "full_hd"
    shard_ids    : Vec<String>      // 该模式包含的分片 ID 列表
  }
  shards[]       : {
    shard_id     : String           // 公开可读的分片标识，如 "core", "voice_jp", "event_201"
    tags         : Vec<String>      // 公开可见的路由 Tag
    key_id       : u32              // 0=公开分片；非0=预发布私有分片
    file_count   : u32              // 仅 key_id==0 填写；私有分片填 0
    total_raw    : u64              // 仅 key_id==0 填写；私有分片填 0
    shard_chunk_id: [u8; 32]        // Sub-Manifest 载荷的 BLAKE3（CAS 键）
    remote_pack_id: u32
    remote_offset : u64
    comp_len     : u32
    raw_len      : u32
    flags        : u8               // Sub-Manifest 自身压缩标志（smart_compress）
  }
```

* **静默预下载私有分片的完整闭环**：客户端从 `subscriptions.bin` 的 `prefetch_shards[]` 取出已配置的目标分片（如 `event_201`）→ 在 `RootManifest.shards[]` 中定位并校验其 `key_id != 0` → 拉取并校验 `shard_chunk_id` 得到该分片的 Sub-Manifest → 对该 Sub-Manifest 调用 `compute_missing_chunks(sub, SyncFilter{.include_all_when_empty = true})`（走 §2.3 矩阵第一行，直接读取其公开 `download_plan`）提交缺失块到 `VolumeStore`；开服下发 32B 活动密钥后即刻解开信封秒开。
* **私有分片预下载策略（必须显式配置，不可默认全量）**：私有分片不出现在任何 `profiles[]` 的展开结果里（§3.3 只收集公开分片的 `shard.tags`），因此必须由独立开关指定，否则会被无差别预下载：
  * **配置来源**：`.conf` 新增可重复键 `prefetch-shard = <shard_id>`（库层对应 `prefetch_private_shards` 列表），逐项校验其确实存在于 `root.shards[]` 且 `key_id != 0`，未知分片或公开分片直接报错。
  * **持久化**：`subscriptions.bin` 增加 `prefetch_shards[]` 字段（格式见 §2.4），与 `subscribed_tags` / `pinned_files` 同属“唯一真值”；`init()` 读到它即按上述闭环自动预下载，**重启后不会重复拉取已落盘的分片块**（由 `store_.has_chunk(shard_chunk_id)` 去重）。
  * **不阻断激活**：预下载失败或未配置时不阻塞 `activate`，私有分片保持未解锁；开服下发密钥后按需补齐即可。
  * **分发粒度**：私有分片**统一整片预下载**，不支持按 Tag 粒度部分拉取（见 §2.3 矩阵第 3~5 行）；这是“未解锁信封不暴露 Tag”安全模型的直接结论。
* **未来加固余地**：若未来要求隐藏分片名或隐藏私有分片密文，仅需将 `shard_id` 改为哈希 ID 并在 Sub-Manifest 外层叠加 `key_id` 加密，不影响现有结构。

### 3.2 保证“未改动分片 `shard_chunk_id` 100% 不变”的四条不变量

1. **分片独立 `download_plan`**：仅含本分片文件引用的块，按本分片文件字典序 + 块序首次出现排列，`plan_index` 严格局部化。
2. **分片独立 `tag_table`**：仅含本分片实际用到的 Tag（字典序去重）。
3. **Sub-Manifest 去全局版本号绑定**：Sub-Manifest 头部固定 `version = 0`，信封 AAD 统一传入 `expected_aad = "shard:<shard_id>:key<key_id>"`；跨版本替换由顶层 `RootManifest.version` 及其密码学绑定的 `shard_chunk_id` 防重放；**`CasVfs::current_version()` 在分片模式下始终返回 `current_root_.version`**（而非 `shard.version == 0`）。
4. **单文件归属唯一分片**：按主 Tag（`out_tags[0]`，或可选 `shard_resolver` 回调）落入唯一分片，`FileEntry.tags` 保留全部叠加 Tag。

### 3.3 `profile` → `subscribed_tags` 归一化与 GC 协同

* **展开规则（唯一真值）**：调用 `set_download_profile(root, profile_name)` 时，在 `root.profiles[]` 中找到目标模式，遍历其 `shard_ids`，从 `root.shards[]` 反查并收集对应分片 `shard.tags` 的并集（强制包含 `"core"`），原子写入 `subscriptions.bin`（`subscribed_tags`）。此后运行期、激活预检与 GC 统一以 `subscriptions.bin` 为唯一真值，用户可在此基础上继续 `subscribe_tag` / `unsubscribe_tag` 微调。
* **增量清单同步与 GC 协同**：拉取 `< 32KB` 的 `RootManifest` → 按 `subscribed_tags`（及私有预下载分片）筛出目标 `shards` → 查 `store_.has_chunk(shard.shard_chunk_id)`，未变分片零下载；GC 联合标记额外标活当前/回滚/pending `RootManifest` 中对应分片的 `shard.chunk_id`。

### 3.4 实装清单（读代码后的收口，`main` 分支实况）

#### 3.4.1 三条必须先纠正的口径

1. **CDN pack 没有帧头，`remote_offset`/`comp_len` 指向载荷本身。** `run_ingest` 是裸密文拼接（`ingest.cpp:526`），44B 帧头只存在于本地 `vol_XXXX.dat`。所以分片镜像作为“pack 里的一个片段”时，偏移口径与 `DownloadPlanEntry` 完全一致，不需要额外跳过 44B。
2. **`shard_chunk_id` 必须是 `BLAKE3(压缩后的分片镜像)`**，不是明文的。理由：客户端 `commit_downloaded_chunks(verify_hash=true)` 校验 `chunk_id == BLAKE3(落入 store 的字节)`，CAS 去重也以存储字节为准。§3.1 写的 `BLAKE3(sub_manifest_payload)` 按此解释（“payload”＝压缩镜像）。
3. **AAD 必须由分片自己提供，而不是由版本号推导。** `open_envelope(env, key, expected_aad, ...)` 已经把 AAD 做成必传参，但 `expected_envelope_aad()` 只有 `v<ver>:key<kid>` 一种拼法，且 `activate_manifest_locked()` 目前用它算。分片要用 `shard:<id>:key<kid>`，所以激活路径不能再自行拼 AAD，而要从 Root 里的 `shard_id` 得到——即每个挂载的分片必须带着自己的 `shard_id`。

#### 3.4.2 确定性与尾部聚类的关系（新发现，必须遵守）

分片清单里每条 chunk 都携带 `(remote_pack_id, remote_offset)`。因此**未改动分片的 `shard_chunk_id` 不变**除了要求§3.2 的四条不变量，还额外要求：**其它分片的块不能把它们引用到的块挤到新偏移**。

这正是 `--prev-manifest` 的尾部聚类（上一版已有块排前段、新增块排尾段）提供的性质——没有它，一个无关文件的改动会让所有分片重算 `shard_chunk_id`，分片缓存全部失效。实装时结论：**分片模式必须与尾部聚类绑定**，`shard_mode` 不搭配 `prev-manifest` 时要么强制、要么在文档里明确写“首次建基线后分片才会稳定”。

#### 3.4.3 客户端容器（原规格未覆盖的最大空白）

`current_manifest_` 是单个 `Manifest`，而分片后一次挂载是“一个 Root + 若干分片清单”。新增：

```cpp
struct MountedShard { std::string shard_id; Manifest manifest; };  // manifest.version 恒为 0
struct MountedRelease { RootManifest root; std::vector<MountedShard> shards; };
```

`manifest_ready_locked`、`compute_missing_chunks`、`build_range_sync_plan`、`rebuild_file_table_locked`、GC、`file_tags`、`is_file_ready` 全部改成“遍历 `shards`”；按不变量 3，`current_version()` 返回 `root.version`。**N=1 的退化情形必须与今天字节级等价**（每份旧清单都能当“只有一个分片”的 release）——这条是第一个里程碑的验收标准。

持久化：`current_manifest.bin` / `rollback_manifest.bin` 换成 `current_root.bin` = Root 序列化 + 已激活 `shard_id[]`；分片清单**不单独存盘**，靠 `store_.has_chunk(shard_chunk_id)` + 读回解压重建（它已经是普通 CAS 块）。

#### 3.4.4 里程碑（每步都要 `make clean && make all && make test`，并验证 MSVC Release 与 `-DCASVFS_USE_ZSTD=1`）

| # | 内容 | 依赖 | 验收 |
| :--- | :--- | :--- | :--- |
| 1 | `MountedRelease` 恒等重构：内部容器化 N=1，线格式与行为零变化 | 无 | 现有 37 项测试全绿，同一输入的清单与包**字节一致** |
| 2 | `RootManifest` 线格式（`"CRMN"`）+ 序列化/反序列化 + 单测 | 无 | `fmt_ver != 1`、截断、`shard_id` 重复、`profiles` 越界引用均拒绝 |
| 3 | `run_ingest` 分片产出（`shard_mode = by-tag`）+ 分片载荷入 pack + `release_*.json`/`base.json` 识别 + `verify` 校验分片载荷 | 1、2 | 同输入两次打包字节一致；未改动分片 `shard_chunk_id` 不变 |
| 4 | 客户端加载 Root：选分片 → 取载荷 → 验哈希 → 建表 → 激活 | 1、2、3 | 只订阅 `core` 的实例不拉其它分片；`current_version() == root.version` |
| 5 | `profile` 归一化、`prefetch-shard`、GC 标活、C ABI/Unity、文档 | 4 | 未变分片零下载；GC 不回收已激活分片 |

#### 3.4.5 已锁定的六项决策（取代原「待拍板」清单）

1. **根清单形式**：独立小文件 `manifest_vNNNN.root.bin`（Magic `"CRMN"`，`fmt_ver = 1`，通常
   `< 32 KB`），不塞进 pack；客户端一次 GET 就能完成离线路由与缓存比对。
2. **分片归属规则（业务大组 + 组内固定桶数）**：不做「一 tag 一片」，也不做全库盲分桶，不引入
   `shard_resolver` 回调；多 tag 文件按 `out_tags[0]`（排序后首 tag）定主 tag。配置用重复键
   `shard = <group>:<tag_spec>:<buckets>`：
   * `<tag_spec>` 为逗号分隔 tag 列表或 `*`（兜底组，吸收未显式命名的长尾 tag）；
   * 组内 `bucket = u64_le(BLAKE3(virtual_path)[0..8]) % K`；`K == 1` 时 `shard_id = <group>`，
     `K > 1` 时 `shard_id = <group>_00 .. <group>_(K-1)`（两位十进制补零，超过 100 用三位）；
   * **`K` 必须显式固定**，不随文件数变化，否则文件数跨阈值会让整组重排；
   * 261119 参考配置：`shard = main:main:16` / `shard = download:download:8` /
     `shard = dynamic:dynamic:4` / `shard = package:*:8`；
   * `FileEntry.tags` 仍保留完整精确 tag；`RootManifest.shards[i].tags` 记录该分片实际包含的
     去重排序 tag 集合，客户端按 `shard.tags ∩ subscribed_tags != ∅` 路由。
3. **Sub-Manifest 格式与 AAD**：每个分片是一份标准 `fmt_ver = 3` `Manifest`，固定 `version = 0`，
   信封 AAD 为 `"shard:<shard_id>:key<key_id>"`（一个 `(shard_id, key_id)` 一份信封）。私有分片
   `key_id != 0` 在 Root 中强制 `file_count = 0, total_raw = 0`；公开分片填真实值。
   分片序列化后经 `smart_compress` **裸字节追加**到 `cdn_pack_vNNNN.bin`；`shard_chunk_id =
   BLAKE3(压缩后的分片镜像)`（与 `VolumeStore` 落盘校验一致）。
4. **delta 复用与稳定性口径（修正 §3.4.2）**：`delta` 模式下未改动块继承历史
   `(remote_pack_id, remote_offset)`，所以未改动分片的 `shard_chunk_id` 天然不变，**不依赖尾部
   聚类**；若新算出的 `shard_chunk_id` 与上一版 Root 相同，直接复用旧 Root 的
   `(pack_id, offset, comp_len, raw_len, flags)`，不重复写入本次 pack。`base` 模式下所有块切到新
   base pack、全部分片刷新一次是正常行为 —— **不要把分片模式与尾部聚类做强制绑定**。
5. **客户端容器与持久化**：`MountedRelease { RootManifest root; std::vector<MountedShard> shards; }`，
   `MountedShard { shard_id, shard_chunk_id, Manifest }`；单体 `"CMNF"` 清单作为 `N = 1` 退化情形
   无缝兼容，`current_version()` 恒返回 `root.version`。持久化 `current_root.bin` /
   `rollback_root.bin` / `pending_manifests/pending_vNNNN.root.bin`；分片清单本身作为普通 CAS 块
   存在 `VolumeStore`，按 `shard_chunk_id` 读回并 `smart_decompress` 重建。**GC 必须额外标活所有
   存活 Root 中相关分片的 `shard_chunk_id`**，否则重启 `init()` 无法重建。
6. **`retain` / `verify` 两层穿透**：识别 `manifest_vNNNN.root.bin` 及 `release_vNNNN.json` /
   `base.json`，同时追踪第一层（`root.shards[].remote_pack_id`）与第二层（解压每个分片后其
   `download_plan[].remote_pack_id`）；`verify` 还要校验 `BLAKE3(payload) == shard_chunk_id`
   以及两层偏移都不越界。

不经 `[phase:N]` 配置语法：配置保持单 `[pack]` 节 + 重复键 `shard = ...` / `profile = ...`。

**实装状态**：

| 里程碑 | 状态 | 落点 |
| :--- | :--- | :--- |
| M1 容器恒等重构 | ✅ | `MountedShard`/`MountedRelease`（`include/casvfs/vfs.hpp`）、`src/vfs.cpp` |
| M2 Root 线格式 | ✅ | `include/casvfs/root_manifest.hpp`、`src/root_manifest.cpp` |
| M3 ingest 分片产出 + verify/retain 两层穿透 | ✅ | `IngestOptions::shard_groups`/`shard_profiles`、`src/ingest.cpp`、`tools/casvfs_cli.cpp` |
| M4 客户端加载 Root | ✅ | `CasVfs::plan_shards` / `activate_root` / `load_shard_manifests` / `current_root`、`current_root.bin`、CLI `plan`/`sync`/`activate` |
| M5 profile / prefetch / GC / C ABI | ✅ | `set_download_profile`、`subscribe_prefetch_shard`/`plan_prefetch_shards`、GC 预取标活、C ABI `casvfs_*_root_*`、Unity 绑定、CLI `profile`/`prefetch` |

M3 的两个细节与本文档原写法不同，以实装为准：

1. **同一版本的多份子清单不能按版本号去重**：`load_previous_manifest_chain` 展开 root 时，一个版本的
   每个分片都是一份 `Manifest`，而 `push_unique_manifest` 按 `version` 去重——直接复用会让复用集合
   只剩第一个分片，delta 于是静默退化成全量重打。展开时必须直接 `push_back`。
2. **profile 里的组名展开只取已发布的分片**：桶没有文件时不产出分片，这是小版本发布的常态；
   但**直接写死的 `shard_id`** 必须存在，拼错要报错，否则订阅会静默落空。

M4 实装时定下的一条口径：**分片清单本身就是块**。`shard_chunk_id = BLAKE3(压缩镜像)`，所以
客户端用与数据块完全相同的 Range 取字节 + `commit_downloaded_chunks` 校验落盘，再
`load_shard_manifests` 读回来算数据计划，最后 `activate_root`。激活时预检对两部分都做：
先逐分片校验载荷（长度 / BLAKE3 / 解压 / 反序列化），再交给原有的「订阅文件块是否齐全」检查，
任何一步失败都不挂载——不存在“挂上了一半分片”的版本。

两处实现细节是评审后才补上的，写在这里免得后人再犯：

1. **分片清单必须走分片重载。** `compute_missing_chunks` / `build_range_sync_plan` 的
   `Manifest` 版本按 `manifest.version` 拼 AAD；子清单的 `version` 是 0，信封却绑在
   `"shard:<id>:key<kid>"` 上，于是**每个信封都打不开**，带 `--tag` / `--file` 的计划会静默返回
   0 个缺失块。现在有 `MountedShard` 重载（`load_shard_manifests` 也改为返回 `MountedShard`
   而不是裸 `Manifest`），`plan` / `sync` 一律传分片视图。
2. **`current_*` 与 `rollback_*` 要成对清理。** 单清单与分片各有一个 `rollback_*` 文件；只清
   `current_*` 的兄弟文件，会在「单 → 分片 → 单」来回切之后让 `init()` 永远优先读到旧的
   `rollback_root.bin`。

### 3.4.7 Step 3 收尾口径（M5）

1. **profile 归一化只写 `subscribed_tags`**：`set_download_profile()` 用 profile 所含分片的
   `tags` 并集（强制含默认 tag）替换订阅，**保留 `pinned_files`**。profile 描述的是“这个安装拥有
   哪些内容类别”，不是“玩家点过哪些文件”。之后仍可用 `subscribe_tag`/`unsubscribe_tag` 微调，
   `subscriptions.bin` 始终是唯一真值，激活预检、计划与 GC 都只读它。
   **私有分片（`key_id != 0`）不贡献 tag**：它们只通过 `prefetch_shards[]` 整片预下载，若把
   `shard.tags` 也算进订阅，任何提到它的 profile 都会把未发布内容拉进订阅（§3.1 的同一条约束）。
2. **预取只针对私有分片**：`plan_prefetch_shards(root)` 返回 `prefetch_shards[]` 里、确实存在于
   Root 且 `key_id != 0` 的分片。公开分片本来就走订阅流程，把它也列进来只会重复下载。
3. **预取分片不在挂载集合里，GC 必须单独标活**：它们没有进 `current_release_.shards`，镜像与
   `download_plan` 都不会被常规路径覆盖。`run_gc()` 因此遍历 `subscriptions_.prefetch_shards`，
   标活镜像块 + 整个 plan（私有分片按设计整片预取，不按 tag 过滤——未解锁的信封看不到 per-file tag）。
4. **C ABI 用字节传 Root**：`casvfs_plan_shards_bytes` / `casvfs_activate_root_bytes` /
   `casvfs_set_download_profile` 都吃 root 的**发布字节**，C 侧不需要建模结构；计划以
   `<shard_id>	<key_id>	<comp_len>` 每行一条返回，沿用既有的缓冲区契约。

`current_root.bin` 与 `current_manifest.bin` 互斥：分片版本写前者（根 + 已挂载分片 id 列表），
单清单写后者（字节与 M1 前完全一致）。`activate` 写完一个会删掉另一个，`init()` 先试 root 再试
manifest，所以一个 store 不会出现两份互相矛盾的版本描述。

#### 3.4.6 新增测试矩阵

| 用例 | 断言 |
| :--- | :--- |
| Root 线格式往返 | 序列化→反序列化逐字段相等；`"CRMN"` 与 `fmt_ver=1` 固定 |
| Root 坏数据 | 截断 / `shard_id` 重复 / `profiles` 引用不存在的分片 → 均拒绝且不崩 |
| 恒等重构 | N=1 release 与重构前的清单、包、文件表读取结果完全一致 |
| 分片确定性 | 同输入两次打包，每个分片镜像与其 `shard_chunk_id` 字节一致 |
| 分片稳定性 | 只改 A 分片的一个文件，B 分片 `shard_chunk_id` 不变 |
| 分片隔离 | 只订阅 `core` 的实例 `compute_missing_chunks` 不含其它分片的块 |
| 载荷校验 | 篡改分片载荷一个字节 → 客户端拒绝并把该分片当未就绪（不崩、不误激活） |
| 跨包引用 | delta 版未变分片指向旧 pack；`retain` 保留被 root 引用的旧包 |


---

## 演进路线总览

| 阶段 | 核心产出 | 前置依赖 | 真实实测基准（4 块/文件, 29B 路径） |
| :--- | :--- | :--- | :--- |
| **Step 1：Manifest 瘦身** | `fmt_ver = 2`（去 v1 兼容）、41B `ChunkRef`、信封压缩、`open_envelope` 统一 `expected_aad` | 无 | `148.0 B` → **108.0 B（−27.0% 未压缩）/ 98.5 B（−33.5% `builtin-lz77`）/ 95.3 B（−35.6% Zstd 参考）** |
| **Step 2：文件 Tag + 模式 B GC** | `fmt_ver = 3` + `tag_table`、`TagResolver` 回调、独立 `--file-list` 白名单、`SyncFilter` 语义矩阵、`is_file_ready`、`subscriptions.bin` | Step 1 | `builtin-lz77` 实测 **99.7 B/块（相对 v1 `−32.6%`）**，Tag 字段净增约 `0.5 B/块`；完整支持按需补齐与可选包卸载 |
| **Step 3：Root + Sub-Manifest 分片** | `RootManifest`（`"CRMN"`）、公开 Tag 路由 + 私有信封、`profile → subscribed_tags` 归一化、`prefetch-shard` 私有分片预下载、4 条分片确定性不变量 | Step 1 + Step 2 | 20GB+ 大项目热更仅拉 `< 32KB` Root + 变动分片（约 `变动块数 × ~98.5B`），未变分片零重下 |
