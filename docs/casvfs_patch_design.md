# CASVFS Patch 临时热修机制设计与开发方案

> 适用仓库：`rexzhao/casvfs-hotupdate-cpp`（基线 `0762183`，`fmt_ver = 5`）
> 目标读者：负责代码实现、CLI / C ABI / Unity 绑定扩展及测试落地的开发 Agent
> 版本口径：`v261110 patch 1`

---

## 0. 模型：Patch 是传输层的清单差量

**`Manifest(A) + patch(A→B) = Manifest(B)`**

Patch 里没有新数据块：它引用的一切字节都已在 CDN 上——新版本的块在它的 delta pack 里，
没变的块在历史 pack 里。所以 patch 只做一件事：**把 A 的文件表改写成 B 的文件表**。

由此推出四条约束，它们互相支撑，改动任何一条都会破坏模型：

1. **不持久化。** 合并后的文件表只活在当前进程。重启回到 `current_root.bin` 指向的版本，
   调用方若仍需要热修就重新 apply。没有 `current_patches.bin`、没有启动恢复、没有
   「过期栈」这种状态要推理。

   **宿主启动顺序的硬约束**：因为 patch 只在内存里，重启后**必须先 `apply_patch` 再跑
   `run_gc`**。反过来做，GC 看不到那份 patch，会把它的块当成无引用块回收——数据不会坏，
   但下次 apply 要重新下载。这条约束只在首次 apply 之前成立，apply 之后 GC 会按
   `applied_patch_` 正常标活。

   同理，**独立的 `casvfs_cli revert-patch` 子命令没有意义**：每次调用都是新进程，`init()`
   时没有任何 patch 被应用，它只能回答「没有 patch」。`revert_patch()` 是给常驻宿主用的
   运行时能力（C ABI 与 Unity 绑定都暴露了），不是 CLI 命令。
2. **不做补丁链。** 一份 patch 直接覆盖 A→B 的全部差异。`v100 → v101 → v102` 是对各自
   相邻版本的一次 apply，不是叠加。`apply_patch` 不接受第二个 patch。
3. **数据块走既有路径。** 缺块计算、下载、BLAKE3 与 Poly1305 校验全部沿用 `plan` /
   `sync` / `activate` 那套，patch 不重复实现任何存储逻辑。
4. **服务端持有全部密钥。** 生成 patch 时两边的信封都必须能打开（否则差量不完整）；
   客户端的密钥只决定它能看到 patch 里的哪部分，与生成无关。

生成入口是独立命令 `make-patch --from --to`，不在 `pack` 里面：`pack` 产正式发布物，
`make-patch` 读两份 manifest 产差量，两者没有共享参数，混在一起只会让 `pack` 的选项表
长出第二套语义。

### 为什么不能对密文做二进制差量

清单的文件表存储链路是 `serialize → zstd → ChaCha20-Poly1305`，而 nonce 由**整个明文**
派生（`nonce = BLAKE3_keyed(key, plaintext)[0..12]`）。明文改一个字节，nonce 就完全变，
密文随之整体变成随机字节。任何 `bsdiff` / `zstd --patch-from` 在这种输入上都是纯噪声。

所以差量必须在**语义层**做：解开两边的信封，逐条比对 `FileEntry`（`raw_size`、`tags`、
每块 `chunk_id` / `raw_offset` / `raw_len` / `flags`），只保留变化的部分。这也是为什么一份
33 MB 的清单元数据能压成几百 KB 的 patch——它比的是「哪些文件变了」，不是「哪些字节变了」。

顺带一个实测结论：两份 `filelist.txt` 里 629 个「md5 变了」的文件，逐字节比对后只有 264 个
内容真的变了，其余 365 个完全相同（打包工具重排了 bundle 元数据）。按 `chunk_id` 比对会
自动排除这 365 个，按文件哈希比对不会——patch 因此比「整文件重下」的口径小得多。

---

## 1. 背景与定位

在真实 6 版本实测中，小热修（如 `261123 → 261128` 仅改 16 个文件、4.0 MB 真实数据）走正常分片发布需要重下 11 片子清单（15.6 MB），清单占比高达 80%。

**Patch 机制的目标**：
- 在两次正式版本发布之间，针对少量应急修改/新增/删除，发布独立的轻量 **Patch 清单 + 数据包**，完全不改动现有 `RootManifest` 与分片清单；
- 支持按**显式有序列表**加载多个 Patch（如 `[patch 1, patch 2, patch 3]`），后者覆盖前者；单 Patch 只是 `count == 1` 的特例；
- 客户端只需下载几 KB 的 Patch 清单 + 变更数据块，挂载后零开销覆写内存文件表；
- 下一次正式发版（`delta` 或 `base`）激活时，**全部 Patch 原子自动失效并清理**，本地已落盘的热修数据块因内容寻址（`chunk_id = BLAKE3(ciphertext)`）被新版本 **0 字节复用**。

### 1.1 核心设计原则

1. **本地单文件原子栈，绝不散落多个磁盘文件**：CDN 上下发独立的 `patch_vNNNN_pMMMM.bin`，客户端本地持久化时将当前生效的有序列表整体写入 **单个原子文件 `current_patches.bin`**（魔数 `"CPTS"`）。无论是调整列表顺序、增删 Patch，还是发正式包时一键全部清空，都只需 **1 次原子写或 1 次 unlink + 目录 fsync**，无半截栈风险。
2. **全量声明式激活（不做 `push`/`pop`）**：服务端下发当前生效的有序 Patch 列表，客户端一次性 `activate_patches(list)` 原子生效，避免增量 `push/pop` 导致端云状态漂移。
3. **`patch_id` 是唯一标识，不表达先后顺序**：客户端**不比较** `patch_id` 大小，从 `[p3]` 切回 `[p1]` 或调整顺序均为合法操作。唯一硬约束是同 `base_version` 下不同内容不得复用同一个 `patch_id`（否则信封 AAD 相同，存在嫁接风险）。正式发版是否已合并所有 Patch 内容属于发布工作流责任，客户端不校验。
4. **不改 `kManifestFmtVer = 5`**：单份 `PatchManifest` 用独立轻量外层头（`"CPAT"`）包裹标准 `Manifest`，完整复用现有的 `download_plan`、加密 `envelopes`、`derive_content_key`、Tag 过滤、订阅与私有密钥机制。
5. **热路径零开销**：`open()`、`read_at()`、`CasChunkStream` 均无需感知 Patch，合并仅发生在 `rebuild_file_table_locked()`。

### 1.2 Patch 对历史 pack 的依赖（重要）

Patch 打包时可通过 `--prev-manifest` 复用历史块以节省热修流量，因此其 `download_plan` 会直接引用**其他历史版本**的 `cdn_pack_vXXXX.bin`。这些被引用的旧 pack 是线上热修的**运行期硬依赖**，不是可清理的历史产物——删掉任意一个，客户端拉取该热修文件时就会立刻失败，且往往只在玩家实际读取到该文件时才暴露。`retain` 策略必须据此无条件保护活跃 Patch 引用的全部 pack（见 §4.2.1）。

---

## 2. 线格式设计

### 2.1 单份 Patch 清单（`PatchManifest`，CDN 产物）

新增独立头文件/实现（或并入 `include/casvfs/manifest.hpp` + `src/manifest.cpp`）：

```cpp
constexpr uint32_t kPatchMagic        = 0x54415043u; // "CPAT" little-endian
constexpr uint32_t kPatchFmtVer       = 1u;
constexpr uint32_t kPatchStackMagic   = 0x53545043u; // "CPTS" little-endian（本地持久化有序栈）
constexpr uint32_t kPatchStackFmtVer  = 1u;
constexpr size_t   kMaxPatchDeletes   = 65535u;
constexpr size_t   kMaxActivePatches  = 32u;         // 防止无限叠罗汉，超出应发正式 delta

struct PatchManifest {
    uint32_t                 base_version = 0; // 必须等于当前激活版本才允许挂载（> 0）
    uint32_t                 patch_id     = 0; // 打包指定的非零整数标识（不排序、不比较先后，同 base_version 下唯一）
    std::vector<std::string> deleted_paths;    // 排序去重的 tombstone 虚拟路径列表
    Manifest                 manifest;         // 标准 fmt_ver=5 Manifest（version == base_version）
};
```

#### 单份 `PatchManifest` 二进制布局（小端）

```text
magic          : u32   (0x54415043 = "CPAT")
fmt_ver        : u32   (1)
base_version   : u32   (> 0)
patch_id       : u32   (> 0)
deleted_count  : u32   (<= kMaxPatchDeletes)
deleted_paths  : deleted_count * (u32 len + bytes)   // 合法规范化虚拟路径，禁止空/重复/绝对/".."
manifest_len   : u32
manifest_bytes : manifest_len bytes                  // serialize_manifest(manifest)
```

#### 本地持久化栈 `current_patches.bin` / `pending_patches.bin` 布局（小端）

```text
magic          : u32   (0x53545043 = "CPTS")
fmt_ver        : u32   (1)
base_version   : u32   (> 0，整条栈统一绑定到同一基线版本)
patch_count    : u32   (1 .. kMaxActivePatches；空栈直接删除文件，不写 0 条栈)
patches[0..N-1]:
    patch_len  : u32
    patch_bytes: patch_len bytes                     // serialize_patch_manifest(patches[i])，严格按覆盖顺序排列
```

### 2.2 安全与反序列化校验

- **信封 AAD 绑定**：Patch 内所有信封使用独立 AAD：
  ```text
  "patch:v" + std::to_string(base_version) + ":p" + std::to_string(patch_id) + ":key" + std::to_string(key_id)
  ```
  防止将其他版本、其他 `patch_id` 或普通清单的信封嫁接到当前 Patch 中。
- **`deserialize_patch_manifest` 强制校验**：
  - `base_version > 0 && patch_id > 0`；
  - `manifest.version == base_version`；
  - `deleted_paths` 非空元素、无重复、无前导 `/`、无盘符/UNC 前缀、无 `..` 逃逸；
  - 读完 `manifest_bytes` 后必须 `r.at_end()`（拒绝尾部多余字节）。
- **`deserialize_patch_stack` 强制校验**：
  - `1 <= patch_count <= kMaxActivePatches`；
  - 每条子 Patch 的 `base_version == stack.base_version`；
  - 栈内所有 `patch_id` 互不重复；
  - 读完后 `r.at_end()`。
- 提供探测函数 `peek_patch_manifest_fmt_ver(data, len, out_fmt_ver)`，供 CLI 自动识别 `CPAT` / `CRMN` / `CMNF`。

---

## 3. 客户端状态、持久化与生命周期（`CasVfs`）

### 3.1 磁盘文件布局

在 `<storage_dir>/` 下新增两个文件（均走 `VolumeStore::atomic_write_file` 与 `VolumeStore::fsync_directory`）：
- `<storage_dir>/current_patches.bin`：当前已激活的有序 Patch 栈；
- `<storage_dir>/pending_manifests/pending_patches.bin`：预下载未激活的有序 Patch 栈（供 GC 保护）。

### 3.2 `CasVfs` 新增成员（`include/casvfs/vfs.hpp`）

均受 `state_mu_` 保护（锁序不变：`update_mu_ -> keyring_io_mu_ -> state_mu_ -> VolumeStore::mu_`）：
```cpp
std::vector<PatchManifest> current_patches_;
std::vector<bool>          current_patch_locked_; // 与 current_patches_ 等长：该层是否有打不开的信封
std::vector<PatchManifest> pending_patches_;
```

### 3.3 `init()` 启动恢复规则

在加载完 `current_release_`、`rollback_release_`、`pending_releases_` 之后：
1. 读取 `current_patches.bin`：
   - 不存在 → `current_patches_.clear()`；
   - 存在但损坏/不可读 → 置 `init_failed_ = true` 并返回 `false`（与 `current_manifest.bin` 同一安全原则，避免 GC 误删无法解析的活跃热修块）；
   - 存在且可读，但 `stack.base_version != current_release_.version` → 视为上次切正式版本崩溃残留的过期栈，**忽略不挂载**（不报错），等下次正式激活或 `clear_patches()` 时清理；
   - 存在且 `stack.base_version == current_release_.version` → 加载到 `current_patches_` 并在 `rebuild_file_table_locked()` 中生效。
2. 读取 `pending_patches.bin`：缺失跳过；损坏同样置 `init_failed_ = true`；可读则加载到 `pending_patches_`（供 GC 标活）。

### 3.4 文件表顺序覆盖（`rebuild_file_table_locked()`）

在现有 `current_release_` 全部 shard 展开完毕之后追加：
```cpp
current_patch_locked_.assign(current_patches_.size(), false);
if (has_current_release_ && !current_patches_.empty() &&
    current_patches_.front().base_version == current_release_.version) {
    for (size_t pi = 0; pi < current_patches_.size(); ++pi) {
        const PatchManifest& pm = current_patches_[pi];
        // 1. 先应用本层删除（tombstone）
        for (const auto& del : pm.deleted_paths) {
            file_table_.erase(del);
        }
        // 2. 再应用本层覆写/新增条目（后者覆盖前者；也可复活前一层删掉的路径）
        const Manifest& om = pm.manifest;
        for (const auto& env : om.envelopes) {
            Key32 k{};
            if (!keyring_.get_key(env.key_id, k)) {
                current_patch_locked_[pi] = true;
                continue;
            }
            std::vector<FileEntry> entries;
            if (!open_envelope(env, k,
                               patch_envelope_aad(pm.base_version, pm.patch_id, env.key_id),
                               om.download_plan, entries)) {
                current_patch_locked_[pi] = true;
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
}
```
> 已打开的 `VirtualFileHandle` 持有旧 `shared_ptr<const FileEntry>`，仍在 `file_snapshots_` 中受 GC 保护，激活、替换或清空 Patch 栈均不会破坏正在进行的读取。

### 3.5 激活、撤回与正式发版自动全部清理

1. **`bool activate_patches(const std::vector<PatchManifest>& patches, bool persist_atomic = true)`**：
   - 传空向量等价于 `clear_patches(persist_atomic)`；
   - 在 `update_mu_` 下执行；
   - **前置合法性校验**：
     - `has_current_release_` 为真，且 `patches.size() <= kMaxActivePatches`；
     - 每条 `pm.base_version == current_release_.version`、`pm.patch_id > 0`；
     - 栈内所有 `pm.patch_id` 互不重复；**不比较** `patch_id` 大小或先后；
   - **就绪前置校验**：逐层检查每条 `pm.manifest` 中所有可解信封里满足 `file_wanted_locked(fe)` 的条目，其 `chunk_id` 必须全部已在 `store_` 中，缺任意一块即返回 `false`；
   - 若 `persist_atomic == true`：原子写 `current_patches.bin`；若 `pending_patches.bin` 存在则 unlink + `fsync_directory`（失败置 `manifest_persistence_uncertain_ = true`）；
   - 若 `persist_atomic == false`：置 `runtime_mount_diverged_ = true`；
   - 更新 `current_patches_`，清空 `pending_patches_`，调用 `rebuild_file_table_locked()`。
2. **`bool clear_patches(bool persist_atomic = true)`**：
   - 一次性撤回全部热修，回到纯净基线版本；
   - `persist_atomic == true` 时若 `current_patches.bin` 存在则 unlink + `fsync_directory`（失败置 `manifest_persistence_uncertain_ = true`）；`persist_atomic == false` 时置 `runtime_mount_diverged_ = true`；清空 `current_patches_` 并 `rebuild_file_table_locked()`。
3. **正式版本切换自动全部清理（`activate_release_locked`）**：
   - 无论 `release.version` 是否变化，显式调用 `activate_manifest` / `activate_root` 均代表切换到目标正式版本：
     - `persist_atomic == true` 时，将 `current_patches.bin` 加入 `stale_paths` 一并 `fs::remove` + `fsync_directory`（失败置 `manifest_persistence_uncertain_ = true`）；
     - 若 `pending_patches.bin` 存在且其 `base_version != release.version`，一并 unlink + `fsync_directory`；
     - 内存清空 `current_patches_`、`current_patch_locked_`（以及过期 `pending_patches_`）。

#### 3.5.1 Tag 过滤一致性（plan / activate / GC 三处统一口径）

`plan`（计算缺失块）、`activate_patches`（就绪前置校验）与 `run_gc`（标活）对每层 Patch 必须使用**同一个 `file_wanted_locked` 判定**（已订阅 tag 或在 `pinned_files` 中）：

- **推论**：同一个 Patch 在不同订阅配置的客户端上下载量不同（例如只订 `main` 的客户端不会下载 `download` tag 的热修块），这是有意设计。
#### 多层缺失块的合并算法（必须按这个顺序做）

`missing_chunks_for(Manifest, filter)` 只接收**单个** Manifest。多层 Patch 不能对每层各调
一次再把结果拼起来 —— 那样跨层的相同 `chunk_id` 会重复计数，且 `(pack_id, offset)` 的
range 合并会失效（两次调用各自合并，结果无法再叠）。正确顺序：

```text
1. 建立合并表  chunk_id -> DownloadPlanEntry
   按栈的覆盖顺序从第 0 层到第 N-1 层，逐层遍历该层满足 file_wanted_locked 的条目
   所引用的块；后写入的覆盖先写入的（同 chunk_id 只保留一份，内容必然相同）。
2. 过滤已在 store_ 中存在的块，得到缺失集合。
3. 按 (remote_pack_id, remote_offset) 排序，再统一走一次 range 合并。
```

实现上直接提供列表入口，不要在上层拼装：

```cpp
// vfs.hpp：count == 1 时与现有单 Manifest 版本等价
std::vector<DownloadPlanEntry> compute_missing_chunks(
    const std::vector<PatchManifest>& patches, const SyncFilter& filter) const;
std::vector<MergedRangeRequest> build_range_sync_plan(
    const std::vector<PatchManifest>& patches, const SyncFilter& filter,
    uint64_t max_gap_bytes, uint64_t max_range_bytes) const;
```

C ABI 同步给出 `casvfs_plan_patches_ranges_bytes(engine, patch_bufs, patch_lens,
patch_count, ...)`，`patch_count == 1` 即单 patch；**不保留**单 patch 专用入口，避免两套
入口逐渐产生分歧。

- **未解锁私有信封口径**（与现有 `compute_missing_chunks(Manifest, filter)` 一致）：
  - 带订阅/tag 过滤的 `plan`：未解锁信封看不到 per-file tag，不会按 tag 拉取其块；
  - 无过滤（或 `include_all_when_empty = true`）的 `plan`：拉取整份 `download_plan`（支持无密钥预下载）；
  - `activate_patches`：只校验可解信封中 `file_wanted_locked` 的条目；
  - `run_gc`：只要该层 `current_patch_locked_[pi] == true`，整层 `download_plan` 全部保活。
- **打包期防误分类提示**：热修文件如果忘了打 tag 会自动落到 `default_tag`（通常为全员订阅的 `core`），导致本应只发给部分玩家的内容下发给全员。`pack-patch` 摘要报告必须显式打印**落入 `default_tag` 的未分类条目数**，方便发布人员复核。

### 3.6 GC 标活（`run_gc()`）

在持有 `update_mu_` 与 `state_mu_` 的标记阶段补充：
- **活跃 Patch 栈**：若 `has_current_release_` 且 `current_patches_` 非空且 `base_version == current_release_.version`，逐层 `pi = 0 .. N-1`：
  - 若 `current_patch_locked_[pi] == true` → 标活该层 `manifest.download_plan` 全部 `chunk_id`；
  - 否则按 `file_wanted_locked` 仅标活订阅/pinned 文件的 `chunk_id`（与 `current_release_` 完全对称）。
- **Pending Patch 栈**：遍历 `pending_patches_`，每层整份 `download_plan` 全部加入 `live_set`。
- **磁盘发散兜底**：`runtime_mount_diverged_ == true` 时，**内存中的 `current_patches_` 与磁盘上的 `current_patches.bin` 可能不是同一组 `patch_id`，两边必须取并集全部标活**（多留块无害，漏标才是数据丢失）。

---

## 4. 离线打包与工具链设计

### 4.1 打包 API（`include/casvfs/ingest.hpp` / `src/ingest.cpp`）

新增 `PatchIngestOptions` + `run_patch_ingest(...)`：

```cpp
struct PatchIngestOptions {
    std::string input_dir;        // 热修文件目录（仅放变更/新增文件，或配合 include_files 白名单）
    std::string output_dir;       // CDN 输出目录
    uint32_t    base_version = 0; // 目标基线版本（必须 > 0）
    uint32_t    patch_id     = 0; // 非零整数标识（由发布脚本分配，同 base_version 下不得重复）
    uint32_t    salt_id      = 1;
    uint32_t    pack_id      = 1; // 本次写入的 pack id（由发布脚本保证唯一）
    Key32       global_salt{};
    std::unordered_map<uint32_t, Key32> envelope_keys;
    std::vector<EnvelopeRule> rules;
    FastCdcConfig cdc_config{};
    int         compression_level = 3;
    std::vector<Manifest>     previous_manifests; // 纯优化：复用历史块省流量（含基线、历史 delta、已有 patch）
    std::vector<std::string>  include_files;      // 变更/新增文件白名单
    std::vector<std::string>  deleted_paths;      // 本次热修需要删除的虚拟路径
    std::function<bool(const std::string&, std::vector<uint8_t>&, std::string&)> content_transform;
    std::function<bool(const std::string&, std::vector<std::string>&)>           tag_resolver;
    std::string default_tag = kDefaultTag;
    uint32_t    read_threads = 0;
};
```

**打包产出（全部走 `StagedArtifact` 暂存 + `atomic_replace_file` 发布）**：
- 数据包：`<output_dir>/cdn_pack_vXXXX.bin`（复用现有 `pack_id` 命名空间）；
- 清单：`<output_dir>/patch_vNNNN_pMMMM.bin`（例如 `patch_v261110_p0003.bin`）；
- 若所有热修文件都命中历史块且无新字节写入，不写空 pack，仅发布 `patch_vNNNN_pMMMM.bin`；
- 报告中输出：`total_files`、`deleted_count`、`default_tag_files`（未分类条目数）、`new_pack_bytes`、`reused_chunks`。

#### 4.1.1 命名碰撞与编号责任划分

| 职责 | 归属 | 说明 |
|---|---|---|
| `patch_id` 唯一性分配、`pack_id` 分配、CDN 目录冲突检查 | **发布脚本 / CI** | `pack-patch` 不扫 CDN 目录、不做目录级命名碰撞检查 |
| `--prev-manifest` 传参 | **纯去重优化** | 仅用于复用历史块省流量，不是碰撞检测手段 |
| 拒绝调用方自身矛盾输入 | **`run_patch_ingest`（纯内存）** | 与现有 `pack` 定位一致：若调用方传入的 `previous_manifests` 里已有块指向本次 `opts.pack_id`，纯内存直接拒绝，避免同命令覆盖自己刚引用的旧包 |

### 4.2 CLI 命令扩展（`tools/casvfs_cli.cpp` & `tools/cli_config.hpp`）

| 命令 | 行为 |
|---|---|
| `pack-patch` | `--base-version`（或 `--base-manifest` 提取 version/salt_id）、`--patch <id>`、`--in`、`--out`、`--pack-id`、`--prev-manifest`、`--file-list`、`--delete <path>`（可重复）、`--ab-rewrite`、`--read-threads` |
| `plan` / `sync` | 新增**可重复**参数 `--patch <path>`，按传入顺序构成有序 Patch 栈。**不把 patch 混进 `--manifest`**：`--manifest` 始终指正式发布物（`CRMN` root 或 `CMNF` 清单），`--patch` 专指热修层，两者可同时出现（先完成正式版本再叠 patch 栈）。`plan` 用 §3.5.1 的合并算法算缺失块；`sync` 先 `register_pending_patches`，用 `ChunkBatchCommitter` 流式拉取提交，带 `--activate` 则调用 `activate_patches` |
| `clear-patches` | `--store <dir>`，调用 `vfs.clear_patches(true)` 撤回全部热修 |
| `inspect` / `verify` | 识别 `CPAT` 文件，展示 `base_version`、`patch_id`、`deleted_paths` 数、信封与 `pack` 引用，并校验 pack 区间存在且不越界 |
| `retain` | 见 §4.2.1 |

`--patch` 的两种用法（都不需要改 `--manifest` 的含义）：

```bash
# 纯热修：当前已装在 v261110 上，只叠两个 patch
casvfs_cli sync --store ./s --cdn ./cdn --patch p1.bin --patch p2.bin --activate

# 正式版本 + 热修一步到位：先把 v261111 装好，再叠同一个栈
casvfs_cli sync --store ./s --cdn ./cdn --manifest manifest_v261111.root.bin \
                --patch p1.bin --patch p2.bin --activate
```

`--patch` 与 `--manifest` 的判断互不依赖：前者由 `CPAT` 魔数校验，后者由 `CRMN` / `CMNF`
校验，传错类型直接报错而不是"猜"。

单文件命令（`inspect` / `verify`）保持 `--manifest <path>`，按魔数自动识别
`CPAT` / `CRMN` / `CMNF`，零歧义。

#### 4.2.1 `retain` 对 Patch 的保留规则

#### 基线确定
- 支持显式 `--base-version <N>`；未指定时读 `base.json`；两者均无时不做版本过滤。
- 低于基线的正式 manifest / root 不再作为引用来源（其块已折进 base 包）。

#### Patch 保活与告警
- **Patch 不参与版本过滤，一律纳入保活集合**（无基线时也正常识别所有 `patch_vNNNN_pMMMM.bin`，保护其 `download_plan` 引用的全部历史 pack）。
- **低基线引用告警**：若某个 Patch 引用了低于基线版本的 pack，打印明确告警（通常意味着构建脚本传入了过期的 `--prev-manifest`；不会导致数据错，但会把本可退役的旧 pack 永久钉在 CDN 上）。
- **多 Patch 并存是正常态，不告警**：多 Patch 叠加模型下，同一 `base_version` 下同时存在
  多个 `patch_vNNNN_p*.bin` 完全合法（客户端按有序栈叠加它们）。`retain` 只需把它们
  **全部列出并全部保活**，不把"同一基线有多个不同 `patch_id`"当成异常。
- `retain` 的唯一告警保留为**引用低于基线版本的 pack**（见上）。

### 唯一性与并存：两个不同的约束

| 约束 | 范围 | 谁检查 |
|---|---|---|
| `patch_id` 栈内唯一 | 单个 `current_patches.bin` / 单次 `activate_patches` 调用内不得重复 | `deserialize_patch_stack`、`activate_patches` |
| CDN 上多个 patch 并存 | 合法，且是叠加模型的常态 | 无人检查，也不需要 |

两者不要混用：CDN 上有多个 patch 文件不代表栈里能出现重复 id，反之亦然。

---

## 5. C ABI 与 Unity C# 绑定扩展

在 `include/casvfs/casvfs_c.h`、`src/casvfs_c.cpp`、`bindings/unity/CasChunkStream.cs` 新增（字符串参数全用 `NativeMethods.Utf8`，保持 `.NET Standard 2.0` 兼容）：

```c
CASVFS_API int32_t CASVFS_CALL casvfs_plan_patch_ranges_bytes(
    casvfs_engine_t* engine,
    const uint8_t* patch_bytes, size_t patch_len,
    const char* tags_nl, const char* files_nl, int32_t include_all_when_empty,
    uint64_t max_gap_bytes, uint64_t max_range_bytes,
    casvfs_range_request_t* out_requests, size_t max_requests,
    size_t* out_total_requests, size_t* out_total_chunks);

CASVFS_API int32_t CASVFS_CALL casvfs_register_pending_patches_bytes(
    casvfs_engine_t* engine,
    const uint8_t* const* patch_bufs, const size_t* patch_lens, size_t patch_count);

CASVFS_API int32_t CASVFS_CALL casvfs_activate_patches_bytes(
    casvfs_engine_t* engine,
    const uint8_t* const* patch_bufs, const size_t* patch_lens, size_t patch_count,
    int32_t persist_atomic);

CASVFS_API int32_t CASVFS_CALL casvfs_clear_patches(
    casvfs_engine_t* engine, int32_t persist_atomic);

/* 查询当前已挂载的 patch 栈：out_base_version 写基线版本（无 patch 时为 0），
 * out_patch_ids 按覆盖顺序写入各 patch_id（cap==0 时仅返回总数 *out_count） */
CASVFS_API int32_t CASVFS_CALL casvfs_current_patches_info(
    casvfs_engine_t* engine,
    uint32_t* out_base_version,
    uint32_t* out_patch_ids, size_t cap, size_t* out_count);
```

- `CasChunkStream.cs` 对应封装：`CasVfsLists.PlanPatchRanges(...)`（复用现有三段式 `PlanRangesCore`）、`RegisterPendingPatches(...)`、`ActivatePatches(...)`、`ClearPatches(...)`、`GetCurrentPatchesInfo(...)`。

---

## 6. 验收测试清单

### C++ 单元测试（`tests/test_casvfs.cpp`）

1. **线格式与校验**：`PatchManifest`（`"CPAT"`）与有序栈（`"CPTS"`）序列化/反序列化往返；拒绝 `base_version == 0`、`patch_id == 0`、`manifest.version != base_version`、栈内重复 `patch_id`、超过 `kMaxActivePatches`、非法 `deleted_paths`（`..` / 绝对路径 / 盘符 / 重复）、尾部脏字节及错误 AAD 嫁接。
2. **覆写 / 新增 / 删除与读回**：在已激活的分片版本 `v100` 上挂载 `patch_v100_p0001`，验证修改文件读到新字节、新增文件可读、`deleted_paths` 文件 `open()` 返回 `nullptr`、未修改文件仍读基线字节。
3. **多 Patch 顺序覆盖与复活**：挂载 `[p1, p2, p3]`：验证后层覆盖前层同路径文件、`p1` 删掉的文件被 `p2` 重新加回可复活、`p1` 新增的文件被 `p3` 删除后不可见；验证**非单调切换**（如 `[p3]` 切回 `[p1]`）合法生效。
4. **一键撤回（`clear_patches`）与正式发版自动全部清理**：`clear_patches(true)` 瞬间恢复纯净 `v100` 且重启保持纯净；在 `v100 + [p1, p2]` 上激活正式版本 `v101` 后，`current_patches.bin` 被删除、`current_patches_` 清空，且 `v101` 复用 `p1/p2` 块时 `plan` 缺失为 0 字节；验证在 `v100` 上拒绝激活 `base_version = 101` 的 Patch。
5. **Tag 过滤一致性（§3.5.1）**：构造包含 `core` 与 `download` 两个 tag 的 Patch，验证仅订阅 `core` 的客户端 `plan` 不拉取 `download` 块、`activate_patches` 成功、`run_gc` 保留 `core` 块不误删；同时验证打包报告正确统计 `default_tag_files`。
6. **对历史 pack 的依赖与 `retain` 规则**：Patch 复用旧版本 pack 中的块，验证 `verify` 通过；`retain` 在有/无 `base.json` 及显式 `--base-version` 下均保活该历史 pack；引用低于基线的 pack 时发出告警；**同一基线存在多个 patch 文件时不告警**（正常态）。
7. **重启恢复与损坏锁存**：激活多 Patch 栈后重启 `CasVfs` 按原顺序自动恢复；破坏 `current_patches.bin` 后 `init()` 返回 `false` 且 GC 被禁止；模拟崩溃残留（`current_patches.bin` 为 `v100` 而 `current_root.bin` 为 `v101`）时 `init()` 忽略过期栈不污染 `v101`。
8. **GC 保护、发散并集与回收**：验证活跃多 Patch 栈、含未解锁私有信封的 Patch、`pending_patches` 的块在 `run_gc()` 后全部存活；`runtime_mount_diverged_` 时内存栈与磁盘栈并集均存活；正式切到 `v101` 后废弃热修块可被 GC 回收；切换期间旧 `VirtualFileHandle` 仍可读完。
9. **CLI 端到端**：`pack`（分片 `v100`）→ `sync --activate` → `pack-patch`（`p1`、`p2`）→ `plan` / `sync --manifest p1 --manifest p2 --activate` → `dump` 校验顺序覆盖结果 → `verify` / `retain` → `clear-patches` 校验恢复。

### 持久化与跨语言测试

10. **Linux Durability（`tests/test_durability.cpp`）**：覆盖 `activate_patches` 写 `current_patches.bin`、`clear_patches` 与 `activate_root` 清理 `current_patches.bin` 时的 `fsync` / `rename` / 目录 `fsync` 故障注入与 `manifest_persistence_uncertain_` 锁存。
11. **Unity P/Invoke（`tests/unity/NativeIntegration.cs`）**：补充 `PlanPatchRanges` → `casvfs_commit_chunks` → `ActivatePatches`（多 Patch 顺序覆盖）→ `CasChunkStream.Read` 读回校验 → `GetCurrentPatchesInfo` → `ClearPatches` 恢复旧字节的完整闭环，并通过 `CasChunkStream.NetStandard20.csproj` 编译闸门。
