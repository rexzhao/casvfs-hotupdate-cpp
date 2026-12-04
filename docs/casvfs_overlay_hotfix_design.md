# CASVFS Overlay 临时热修机制设计与开发方案

> 适用仓库：`rexzhao/casvfs-hotupdate-cpp`（基线 `0762183`，`fmt_ver = 5`）
> 目标读者：负责代码实现、CLI/C ABI/Unity 绑定扩展及测试落地的开发 Agent

---

## 1. 背景与定位

在真实 6 版本实测中，小热修（如 `261123 → 261128` 仅改 16 个文件、4.0 MB 真实数据）走正常分片发布需要重下 11 片子清单（15.6 MB），清单占比高达 80%。

**Overlay 机制的目标**：
- 在两次正式版本发布之间，针对少量应急修改/新增/删除（通常数个至数百个文件），发布一个独立的轻量 **Overlay 清单 + 数据包**，完全不改动现有 `RootManifest` 与分片清单；
- 客户端只需下载几 KB 的 Overlay 清单 + 变更数据块，挂载后零开销覆写内存文件表；
- 下一次正式发版（`delta` 或 `base`）时，Overlay 自动失效并删除，且本地已落盘的热修数据块因内容寻址（`chunk_id = BLAKE3(ciphertext)`）被新版本 **0 字节复用**。

### Overlay 对历史 pack 的依赖（重要）

Overlay 的价值来自「命中历史块」，因此它的 `download_plan` 会引用**别的版本**的
`cdn_pack_v<旧版>.bin` —— 一个热修里改了几个小文件，绝大部分块仍在旧包里。
这让 CDN 侧多出一条硬约束：

> **Overlay 引用的每一个历史 pack 都必须与 overlay 一起保留在 CDN 上。**

它不是「发布完就可以清理的历史产物」，而是活跃 overlay 的**运行期依赖**。
删掉任意一个被引用的旧 pack，线上热修会立刻表现为「块拉不到 / 校验失败」，
而且只在客户端真正去读那个文件时才暴露。

`retain` 因此必须把 overlay 的引用一并算进保活集合（见 §4.2）。
这条约束的范围如何精确计算（要不要按"仍有多少客户端可能装这个 overlay"来收窄、
是否引入引用计数或 TTL）暂不展开，先按「保留全部被引用的历史 pack」这个保守策略实现；
这条约束的精确算法（要不要按「还有多少客户端可能装这个 overlay」收窄）以后再考虑，
当前策略是「保留全部被引用的历史 pack」。

### 核心设计原则
1. **单文件累积，绝不做补丁链**：同一 `base_version` 下的连续热修（`p1 → p2 → p3`），后一次 Overlay 直接包含相对 `base_version` 的全部有效热修条目，原子替换本地 `current_overlay.bin`。本地永远最多 1 个活跃 Overlay。
2. **不改 `kManifestFmtVer = 5`**：Overlay 用独立轻量外层头（`"COVL"`）包裹标准 `Manifest`，完整复用现有的 `download_plan`、加密 `envelopes`、`derive_content_key`、Tag 过滤、订阅与私有密钥机制。
3. **热路径零开销**：`open()`、`read_at()`、`CasChunkStream` 均无需感知 Overlay，合并仅发生在 `rebuild_file_table_locked()`。

---

## 2. 线格式设计（`OverlayManifest`）

新增独立头文件/实现（或并入 `include/casvfs/manifest.hpp` + `src/manifest.cpp`）：

```cpp
constexpr uint32_t kOverlayMagic  = 0x4C564F43u; // "COVL" little-endian
constexpr uint32_t kOverlayFmtVer = 1u;
constexpr size_t   kMaxOverlayDeletes = 65535u;

struct OverlayManifest {
    uint32_t                 base_version = 0; // 必须等于当前激活版本才允许挂载
    uint32_t                 patch_seq    = 0; // >= 1，打包时指定的标识；见下方「patch_seq 的定位」
    std::vector<std::string> deleted_paths;    // 排序去重的 tombstone 虚拟路径列表
    Manifest                 manifest;         // 标准 fmt_ver=5 Manifest（version == base_version）
};
```

### `patch_seq` 的定位

`patch_seq` 是**打包时由发布方指定的整数标识**，不是时序，也不是硬性约束：

- **语义**：一个 patch 对应一份固定的热修内容。`(base_version, patch_seq)` 唯一确定一份 Overlay。
  两者的关系由发布脚本维护（通常就是一个自增 id），CASVFS 不解释、不排序、不校验先后。
- **不要求单调递增**：客户端装过 `p3` 之后再次收到 `p1` 是合法的。那条路径在运行时就等于
  「把热修内容换成 p1 的那一份」——这正是重新装回某个旧热修的正当用法。因此
  激活时**不做** `patch_seq` 比较，也不存在「回退」这个动作需要被拒绝。
- **唯一的硬性要求：不重复**。同一个 `base_version` 下，两份内容不同的 Overlay 不能共用
  同一个 `patch_seq`，否则 AAD 会相同，信封可以互相嫁接（见下）。若确实发生了碰撞，
  由发布流程负责（复用同一个序号 = 声称是同一份 patch）；CASVFS 侧只保证
  碰撞后的行为是**解密失败/校验失败**，不会是静默读到错误内容。
- **不再承担**「哪个更新」的判断：正式发版与 overlay 内容是否一致属于工作流问题，
  不在客户端校验范围内。

### 二进制布局（小端）

```text
magic          : u32   (0x4C564F43 = "COVL")
fmt_ver        : u32   (1)
base_version   : u32   (> 0)
patch_seq      : u32   (> 0，打包时指定，同 base_version 下不得重复)
deleted_count  : u32   (<= kMaxOverlayDeletes)
deleted_paths  : deleted_count * (u32 len + bytes)   // 合法规范化虚拟路径，禁止空/重复/绝对/".."
manifest_len   : u32
manifest_bytes : manifest_len bytes                  // serialize_manifest(manifest)
```

### 安全与反序列化校验
- **信封 AAD 绑定**：Overlay 内所有信封使用独立 AAD：
  ```text
  "overlay:v" + std::to_string(base_version) + ":p" + std::to_string(patch_seq) + ":key" + std::to_string(key_id)
  ```
  防止将其他版本或普通清单的信封嫁接到 Overlay 中，也防止把 `p1` 的信封挪进 `p2`。
  `patch_seq` 在这里只起「区分身份」的作用，不表达先后。
- 反序列化强制校验：
  - `base_version > 0 && patch_seq > 0`（只验非零，不比较大小）；
  - `manifest.version == base_version`；
  - `deleted_paths` 非空元素、无重复、无前导 `/` 或 `..` 逃逸；
  - 读完 `manifest_bytes` 后必须 `r.at_end()`（拒绝尾部多余字节）。
- 提供探测函数 `peek_overlay_manifest_fmt_ver(data, len, out_fmt_ver)`，供 CLI 自动识别 `COVL` / `CRMN` / `CMNF`。

---

## 3. 客户端状态、持久化与生命周期（`CasVfs`）

### 3.1 磁盘文件布局

在 `<storage_dir>/` 下新增两个路径（均复用 `VolumeStore::atomic_write_file` 与 `VolumeStore::fsync_directory`）：
- `<storage_dir>/current_overlay.bin`：当前已激活的 Overlay；
- `<storage_dir>/pending_manifests/pending_overlay.bin`：预下载未激活的 Overlay（单槽位，供 GC 保护）。

### 3.2 `CasVfs` 新增成员（`include/casvfs/vfs.hpp`）

均受 `state_mu_` 保护（锁序不变：`update_mu_ -> keyring_io_mu_ -> state_mu_ -> VolumeStore::mu_`）：
```cpp
OverlayManifest current_overlay_;
bool            has_overlay_    = false;
bool            overlay_locked_ = false; // 至少一封信封打不开（缺密钥或校验失败），供 GC 整份保活
OverlayManifest pending_overlay_;
bool            has_pending_overlay_ = false;
```

### 3.3 `init()` 启动恢复规则

在加载完 `current_release_`、`rollback_release_`、`pending_releases_` 之后：
1. 读取 `current_overlay.bin`：
   - 不存在 → `has_overlay_ = false`；
   - 存在但损坏/不可读 → 置 `init_failed_ = true` 并返回 `false`（与 `current_manifest.bin` 同一安全原则，避免 GC 误删无法解析的活跃热修块）；
   - 存在且可读，但 `overlay.base_version != current_release_.version` → 视为历史残留过期文件，不挂载（`has_overlay_ = false`），不报错；
   - 存在且 `overlay.base_version == current_release_.version` → 挂载并在 `rebuild_file_table_locked()` 中生效。
2. 读取 `pending_overlay.bin`：缺失跳过；损坏同样置 `init_failed_ = true`；可读则加载到 `pending_overlay_`（供 GC 标活）。

### 3.4 文件表合并（`rebuild_file_table_locked()`）

在现有 `current_release_` 全部 shard 展开完毕之后追加：
```cpp
overlay_locked_ = false;
if (has_current_release_ && has_overlay_ &&
    current_overlay_.base_version == current_release_.version) {
    // 1. 先应用删除（tombstone）
    for (const auto& del : current_overlay_.deleted_paths) {
        file_table_.erase(del);
    }
    // 2. 再应用覆盖/新增条目
    const Manifest& om = current_overlay_.manifest;
    for (const auto& env : om.envelopes) {
        Key32 k{};
        if (!keyring_.get_key(env.key_id, k)) {
            overlay_locked_ = true;
            continue;
        }
        std::vector<FileEntry> entries;
        if (!open_envelope(env, k,
                           overlay_envelope_aad(current_overlay_.base_version,
                                                current_overlay_.patch_seq, env.key_id),
                           om.download_plan, entries)) {
            overlay_locked_ = true;
            continue;
        }
        for (auto& fe : entries) {
            std::string path = fe.virtual_path;
            auto snapshot = std::make_shared<const FileEntry>(std::move(fe));
            file_snapshots_.emplace_back(snapshot);
            file_table_[std::move(path)] = std::move(snapshot);
        }
    }
}
```
> 已打开的 `VirtualFileHandle` 持有旧 `shared_ptr<const FileEntry>`，仍在 `file_snapshots_` 中受 GC 保护，激活或撤回 Overlay 不会破坏正在进行的读取。

### 3.5 激活、撤回与正式发版自动失效

1. **`bool activate_overlay(const OverlayManifest& overlay, bool persist_atomic = true)`**：
   - 在 `update_mu_` 下执行；
   - **版本校验**：要求 `has_current_release_ && overlay.base_version == current_release_.version`，否则返回 `false`；
   - **不比较 `patch_seq`**：任意 `patch_seq` 都可以替换掉当前的，包括比它小的。
     语义是「把热修内容换成这一份」，不是「升级」。要回到某个旧热修就激活那份；
     要回到纯净基线用 `clear_overlay`。
   - **就绪前置校验**：复用 `release_ready_locked` 逻辑，检查 `overlay.manifest` 中所有可解信封里满足 `file_wanted_locked(fe)` 的条目，其 `chunk_id` 必须全部已在 `store_` 中，缺任意一块即返回 `false`；
     这里的 `file_wanted_locked` 用的是**当前订阅**，与正式版本完全同一套判定 ——
     overlay 里那些 `tag` 不在订阅内、且未被 pin 的条目允许缺席，否则
     「只订了 `main` 的客户端」会因为一个 `download` tag 的热修文件而无法激活；
   - 若 `persist_atomic == true`：原子写 `current_overlay.bin`；若 `pending_overlay.bin` 存在则 unlink + `fsync_directory`（失败置 `manifest_persistence_uncertain_ = true`）；
   - 若 `persist_atomic == false`：置 `runtime_mount_diverged_ = true`；
   - 更新 `current_overlay_`、`has_overlay_ = true`，清空 `pending_overlay_`，调用 `rebuild_file_table_locked()`。
2. **`bool clear_overlay(bool persist_atomic = true)`**：
   - 用于应急回退热修，回到纯净基线版本；
   - 原子 unlink `current_overlay.bin` + `fsync_directory`（`persist_atomic == true` 时），清空内存并 `rebuild_file_table_locked()`。
3. **正式版本切换自动失效（`activate_release_locked`）**：
   - 无论 `release.version` 是否变化，显式调用 `activate_manifest` / `activate_root` 均代表切换到目标正式版本，应自动清空内存中的 `has_overlay_ = false` 并将 `current_overlay.bin` 加入 `stale_paths` 一并清理（失败置 `manifest_persistence_uncertain_ = true`）。
   - 同时：若 `pending_overlay_` 存在且其 `base_version != release.version`，也一并清理过期 `pending_overlay.bin`。

### 3.5.1 `plan` / `sync` 的 tag 过滤（与激活保持一致）

客户端不是「把 overlay 整个下载下来」，而是**按当前订阅取它需要的部分**。
`plan_overlay` 枚举 `overlay.manifest` 里可解的信封，对每个 `FileEntry`：

- `file_wanted_locked(fe)` 为真 → 它的 `chunk_id` 计入缺失集合与 range 计算；
- 为假（tag 不在订阅内且未 pin）→ **跳过，不下载**。

这与 `release_ready_locked`、`run_gc` 用的是同一个判定函数，三处必须一致，
否则会出现「plan 说下载完了，activate 却说缺块」这种自相矛盾的状态。

#### 未解锁信封的口径（与 `SyncFilter` 完全一致）

overlay 的 plan **直接复用现有的 `missing_chunks_for(...)`**，不另写一套遍历，
所以它天然继承 `SyncFilter` 的既有语义（`include/casvfs/vfs.hpp:31-42`）：

| 情形 | 行为 |
|---|---|
| 带 tag/path 过滤 | 只按**能解开的信封**里的 `FileEntry` 匹配。解不开的私有信封看不到 per-file tag，**不会**按 tag 拉它的块 |
| 无过滤 + `include_all_when_empty = true` | 取整份 `download_plan`，**包含**解不开信封的块（这是预下载私有分片的唯一路径） |
| 无过滤 + `include_all_when_empty = false` | 返回空 |

这样 plan / activate / GC 三者在公开与私有信封下都自洽：

- 只订 `main` 的客户端，用过滤形式 plan → 不会为一把自己没有的私有密钥去拉块；
- 预下载私有热修，用无过滤形式 plan → 拿到全部块，`activate` 时因信封打不开而
  `overlay_locked_ = true`，GC 按整份 plan 保活（§3.6），等密钥到了直接可读。

推论（实现时容易踩）：**同一个 overlay 在不同客户端上的下载量不同**。
只订 `main` 的客户端可能只下几十 KB，订了 `full` 的会下一整个热修。这是有意的 ——
overlay 复用现有 tag 机制，不另造一套「整个 overlay 必须全下」的规则。

打包侧对应的 `tag_resolver` 决定每条条目落在哪个 tag；如果某个热修文件忘了打 tag，
它会落到 `default_tag`（默认 `core`），而那通常是所有客户端都订的 —— 于是「本只该给
部分玩家」的应急内容会发给所有人。打包时应当在报告里列出未分类条目数，别让它静默落到默认 tag。

---

### 3.6 GC 标活（`run_gc()`）

在持有 `update_mu_` 与 `state_mu_` 的标记阶段补充：
- **活跃 Overlay**：若 `has_overlay_ && current_overlay_.base_version == current_release_.version`：
  - 若 `overlay_locked_ == true` → 将 `current_overlay_.manifest.download_plan` 全部 `chunk_id` 加入 `live_set`；
  - 否则按 `file_wanted_locked` 仅标活订阅/pinned 文件的 `chunk_id`（与 `current_release_` 逻辑完全对称）。
- **Pending Overlay**：若 `has_pending_overlay_` → 将 `pending_overlay_.manifest.download_plan` 全部 `chunk_id` 加入 `live_set`。
- **磁盘发散兜底**：`runtime_mount_diverged_ == true` 时，额外从磁盘读取 `current_overlay.bin` 并标活其全部 `download_plan`。
  内存与磁盘的 overlay 不一定是同一个 `patch_seq`（`persist_atomic=false` 挂载后崩溃就会这样），
  两边都要标活：这只会多留几个块，不会漏标 —— 漏标才是数据丢失。

---

## 4. 离线打包与工具链设计

### 4.1 打包 API（`include/casvfs/ingest.hpp` / `src/ingest.cpp`）

新增 `OverlayIngestOptions` + `run_overlay_ingest(...)`：

```cpp
struct OverlayIngestOptions {
    std::string input_dir;        // 热修文件目录（仅放变更/新增文件，或配合 include_files 白名单）
    std::string output_dir;       // CDN 输出目录
    uint32_t    base_version = 0; // 目标基线版本（必须 > 0）
    uint32_t    patch_seq    = 1; // 热修标识（>= 1，由发布脚本指定；同 base_version 下不得重复）
    uint32_t    salt_id      = 1;
    uint32_t    pack_id      = 1; // 使用独立的新 pack_id，严禁与历史包碰撞
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys;
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    std::vector<Manifest>     previous_manifests; // 复用历史块（含基线、历史 delta、上一个 patch）
    std::vector<RootManifest> previous_roots;     // 校验 pack_id 碰撞
    std::vector<std::string>  include_files;      // 变更/新增文件白名单
    std::vector<std::string>  deleted_paths;      // 本次热修需要删除的虚拟路径
    std::function<bool(const std::string&, std::vector<uint8_t>&, std::string&)> content_transform;
    std::function<bool(const std::string&, std::vector<std::string>&)>           tag_resolver;
    std::string default_tag = kDefaultTag;
    uint32_t    read_threads = 0;
};
```

**打包产出（全部走 `StagedArtifact` 暂存 + `atomic_replace_file` 发布）**：
- 数据包：`<output_dir>/cdn_pack_vXXXX.bin`（直接复用现有 `pack_id` 命名空间，不引入新 pack 文件名格式）；
- 清单：`<output_dir>/overlay_vNNNN_pMMMM.bin`（例如 `overlay_v261123_p0001.bin`）；
- 若所有热修文件都命中历史块且无新字节写入，允许产出空 pack（或不写空 pack，仅发布 `overlay_vNNNN_pMMMM.bin`）。

### 4.1.1 碰撞检测不在打包命令里

`pack-overlay` **不做任何命名冲突检查**，也不扫描 CDN 目录。是否与已发布内容撞名，
由外部发布脚本判断 —— 打包命令只负责「把这份热修打成正确的字节」。

这与 `pack` 的现有行为一致：`pack` 里那段碰撞检测（扫描 `previous_manifests` 的
`download_plan` 与 `previous_roots` 的 `shard.remote_pack_id`）**不是主动发现冲突**，
而是「拒绝一种调用方已经告诉它的错误」—— 只有调用方把历史清单传进来，它才能看到
旧清单指向同一个 pack id。不传就完全不知道 CDN 上有什么，也不会去问。

`pack-overlay` 保持同样的姿态，而且更彻底：

- **`--prev-manifest` 不是必需的**。传它是为了命中历史块少传字节（纯优化），
  不是碰撞检测；不传也能正确产出。
- 因此不存在「漏传导致漏检」的问题，因为本来就不做检测。
- 目标文件已存在时，写入沿用现有的 `StagedArtifact` + `atomic_replace_file` 语义：
  **覆盖**。这与 `pack` 一致，不额外加限制。

**但保留一条纯内存检查**：既然 §4.1.1 之外已经要把 `previous_manifests` 读进内存做块复用，
顺手做一次零 I/O 的自洽校验几乎没有成本：

```text
若存在 dp ∈ previous_manifests[*].download_plan，且 dp.remote_pack_id == opts.pack_id
    → 失败：「上一份清单已经把块放在 pack <id> 里，本次会覆盖它」

若存在 shard ∈ previous_roots[*].shards，且 shard.remote_pack_id == opts.pack_id
    → 失败（同上，覆盖分片镜像的情况）
```

这段与 `run_ingest` 现有的两段检查（`src/ingest.cpp:631` 与 `:645`）逻辑相同，
约 10 行；它不扫目录、不读任何新文件，纯粹是对**已经加载好的对象**做一致性判断。
传了 `--prev-manifest` 就顺手挡住最伤的误覆盖（旧清单的 offset 指向新字节），
不传则什么也不做 —— 与「发布脚本负责 CDN 目录」并不冲突。

命名约定与责任划分：

| 谁 | 负责什么 |
|---|---|
| 发布脚本 | 决定 `base_version` / `patch_seq` / `pack_id`；确保 CDN 上没有同名产物；记录 patch 与 seq 的对应关系 |
| `pack-overlay` | 按给定的三个编号产出 `overlay_v<base>_p<seq>.bin` 与 `cdn_pack_v<pack_id>.bin` |

`patch_seq` 的语义（§2）因此更清晰：**同一个序号代表同一份 patch，这个约定由发布脚本持有**。
让某份热修改内容就换序号，不要让两个不同内容共用一个序号 —— 但这是流程约束，
不是打包器能也不该替谁检查的事。

> 覆盖一个已存在的 `cdn_pack_vXXXX.bin` 是有实际风险的（旧清单的 offset 会指向新字节）。
> `pack` 通过「传了历史清单就拒绝」来兜住最常见的误用；overlay 侧依赖脚本先查 CDN。
> 若希望这条约束硬一些，应该加在发布脚本里，而不是散落在两个打包入口。

### 4.2 CLI 命令扩展（`tools/casvfs_cli.cpp` & `tools/cli_config.hpp`）

| 命令 | 行为 |
|---|---|
| `pack-overlay` | 接收 `--base-version`（或 `--base-manifest` 自动提取 version/salt_id）、`--patch <n>`（打包方指定，同 base 下不复用序号即可）、`--in`、`--out`、`--pack-id`、`--prev-manifest`（可选，仅用于复用历史块省流量）、`--file-list`、`--delete <path>`（可重复）、`--ab-rewrite`、`--read-threads`。不检查命名冲突，见 §4.1.1 |
| `plan` / `sync` | `load_release_target` 增加 `COVL` 魔数识别：`plan` 直接按 `OverlayManifest` 算出缺失块与 range；`sync` 先 `register_pending_overlay`，用现有 `ChunkBatchCommitter` 流式拉取提交，带 `--activate` 则调用 `activate_overlay` |
| `clear-overlay` | `--store <dir>`，调用 `vfs.clear_overlay(true)` 撤回当前热修 |
| `inspect` / `verify` | 识别 `COVL` 文件，展示 `base_version`、`patch_seq`（仅作标识展示）、`deleted_paths` 数、信封与 `pack` 引用，并校验 pack 区间存在且越界检查通过 |
| `retain` | 见 §4.2.1：基线版本决定扫描范围，overlay 一律纳入保活；引用了基线之前版本的 overlay 给警告 |

### 4.2.1 `retain`：基线版本、扫描范围与 overlay 警告

`retain` 回答的是「在这个 CDN 目录里，哪些 pack 已经没有任何发布物引用、可以删」。
它需要知道**从哪个版本开始算**，因为一个 base 会把历史折叠进自己的包：

```text
casvfs_cli retain --cdn <dir> [--base-version <n>] [--verbose]
```

**基线版本的确定**（按优先级）：

1. 显式 `--base-version <n>`；
2. 否则读 `<dir>/base.json` 的 `base_version`（现有行为）；
3. 两者都没有 → 不做版本过滤，目录里所有 `manifest_v*.bin` 都算引用来源。

`--base-version` 存在的理由是 `base.json` 可能有多个（多个内容线共用一个 CDN 目录），
或者运维想按某条线单独清。**低于基线的 manifest 不再被当作引用来源** —— 它们的块已
折进 base 包，留着它们反而会让本该回收的旧包永远保活。

#### overlay 的处理

overlay **不参与版本过滤**，一律纳入保活：

- 它引用的 `remote_pack_id` 全部加进 keep 集合，不论被引用的 pack 属于哪个版本。
  overlay 的价值就是命中历史块，过滤掉旧的会直接把它变成半个包。
- 没有指定（也读不到）基线版本时，同样正常识别 overlay —— overlay 的存在不依赖
  基线信息，扫描逻辑与有没有 `--base-version` 无关。

#### 警告：overlay 引用了基线之前的版本

指定了基线版本（显式或来自 `base.json`）时，检查每个 overlay 的引用：

- 若某 overlay 引用的所有 pack 都属于 `>= base_version`，正常，静默；
- 若引用了**低于** `base_version` 的 pack，在 stderr 打警告并说明后果：

```text
warning: overlay_v261123_p0001.bin (base v261123) references pack v261119,
         which is older than the baseline v261123.
         Those chunks are already folded into the v261123 base, so this overlay
         is NOT self-describing against the current baseline — it keeps that old
         pack alive. This usually means the overlay was built against a stale
         --prev-manifest (or a previous base).
```

这条警告的意义：**正常构建的 overlay 只应引用基线及之后的 pack**。出现了更旧的引用，
说明打包时喂进去的历史清单是过期的（例如拿上一轮 base 之前的 delta 当
`--prev-manifest`）。它的后果不是数据错误 —— 块仍然能取到、内容仍然正确 —— 而是
**把一个本该回收的旧包钉死在 CDN 上**，而且不会有人发现。

`retain` **只警告不裁决**：仍然把这些 pack 全部保留。理由与之前一致：它看不到客户端
状态，漏删的代价是浪费磁盘，误删的代价是线上热修失效。硬失败会把「先清目录再修
overlay」这种合理操作也堵死。

存在多个 overlay 时也一并列出（`base_version` / `patch_seq` / 文件名）——「同一 base 下
只应有一个活跃 overlay」是发布流程约定，出现多个通常意味着旧 patch 忘了清理，
但 `retain` 仍然保留全部。

---

## 5. C ABI 与 Unity C# 绑定扩展

在 `include/casvfs/casvfs_c.h`、`src/casvfs_c.cpp`、`bindings/unity/CasChunkStream.cs` 新增（全用 `NativeMethods.Utf8` 保持 `.NET Standard 2.0` 兼容）：

```c
CASVFS_API int32_t CASVFS_CALL casvfs_plan_overlay_ranges_bytes(
    casvfs_engine_t* engine,
    const uint8_t* overlay_bytes, size_t overlay_len,
    const char* tags_nl, const char* files_nl, int32_t include_all_when_empty,   // 与 §3.5.1 同一过滤
    uint64_t max_gap_bytes, uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests, size_t max_requests,
    size_t* out_total_requests, size_t* out_total_chunks);

CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_overlay_bytes(
    casvfs_engine_t* engine, const uint8_t* overlay_bytes, size_t overlay_len);

CASVFS_API int32_t CASVFS_CALL casvfs_activate_overlay_bytes(
    casvfs_engine_t* engine, const uint8_t* overlay_bytes, size_t overlay_len,
    int32_t persist_atomic);

CASVFS_API int32_t CASVFS_CALL casvfs_clear_overlay(
    casvfs_engine_t* engine, int32_t persist_atomic);

/* 返回当前已挂载 overlay 的 base_version 与 patch_seq；无 overlay 时均写 0 并返回 CASVFS_OK。
   patch_seq 只是标识，调用方不应据此判断新旧。 */
CASVFS_API int32_t CASVFS_CALL casvfs_current_overlay_info(
    casvfs_engine_t* engine, uint32_t* out_base_version, uint32_t* out_patch_seq);
```

- `CasChunkStream.cs` 对应封装：`CasVfsLists.PlanOverlayRanges(...)`（复用现有三段式 `PlanRangesCore`）、`RegisterPendingOverlay(...)`、`ActivateOverlay(...)`、`ClearOverlay(...)`、`GetCurrentOverlayInfo(...)`。

---

## 6. 验收测试清单

### C++ 单元测试（`tests/test_casvfs.cpp`）
1. **线格式与校验**：`OverlayManifest` 序列化/反序列化往返；拒绝 `base_version == 0`、`patch_seq == 0`（大小不作限制，`p1` 可以在 `p3` 之后激活）、`manifest.version != base_version`、非法 `deleted_paths`（`..` / 绝对路径 / 重复）、尾部脏字节及错误 AAD 嫁接。
2. **覆写 / 新增 / 删除与读回**：在已激活的分片版本 `v100` 上挂载 `overlay_v100_p0001`，验证修改文件读到新字节、新增文件可读、`deleted_paths` 文件 `open()` 返回 `nullptr`、未修改文件仍读基线字节。
3. **累积替换（`p1 → p2`）与撤回（`clear_overlay`）**：挂载 `p2` 替换 `p1`；调用 `clear_overlay(true)` 后所有覆写/删除瞬间恢复为纯净 `v100`，重启后保持纯净。
4. **版本不匹配拒绝 & 正式发版自动失效**：在 `v100` 上拒绝激活 `base_version = 101` 的 overlay；从 `v100 + p1` 激活正式版本 `v101` 后，`current_overlay.bin` 被删除、`has_overlay_` 归零，且 `v101` 复用 `p1` 块时 `plan` 缺失为 0 字节。
5. **重启恢复与损坏锁存**：激活 `overlay` 后重启 `CasVfs` 自动恢复；破坏 `current_overlay.bin` 后 `init()` 返回 `false` 且 GC 被禁止。
6. **GC 保护与回收**：验证活跃 overlay、含未解锁私有信封的 overlay、`pending_overlay` 的块在 `run_gc()` 后全部存活；正式切到 `v101` 后废弃的热修块可被 GC 回收；切换期间旧 `VirtualFileHandle` 仍可读完。
7. **tag 过滤一致性**：构造一个含 `main` 与 `private` 两个 tag 的 overlay，只订阅 `main`。
   验证 `plan` 只报 `main` 的块、`sync --activate` 能成功激活（不因 `private` 缺块而失败）、
   `run_gc()` 不会回收 `private` 的块（它属于未开启的 tag，但仍在活跃 overlay 的 plan 里）。
8. **overlay 对历史 pack 的依赖**：overlay 引用 `v100` 的块，`retain` 必须保留该 pack；
   换用「引用低于基线版本的 overlay」时 `retain` 输出警告但仍不删除。
9. **CLI 端到端**：`pack`（分片 `v100`）→ `sync --activate` → `pack-overlay`（`p1`）→ `plan` / `sync --activate` → `dump` 校验内容 → `verify` / `retain` → `clear-overlay` 校验恢复。

### 持久化与跨语言测试
10. **Linux Durability（`tests/test_durability.cpp`）**：覆盖 `activate_overlay` 与 `activate_root` 清理 `current_overlay.bin` 时的 `fsync` / `rename` / 目录 `fsync` 故障注入与 `manifest_persistence_uncertain_` 锁存。
11. **Unity P/Invoke（`tests/unity/NativeIntegration.cs`）**：补充 `PlanOverlayRanges` → `casvfs_commit_chunks` → `ActivateOverlay` → `CasChunkStream.Read` 读回新字节 → `ClearOverlay` 恢复旧字节的完整闭环，并通过 `CasChunkStream.NetStandard20.csproj` 编译闸门。
