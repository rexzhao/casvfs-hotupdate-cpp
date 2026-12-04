# CASVFS 动态追加分桶（Append-Only / Generational Sharding）设计与推演方案

> 适用仓库：`rexzhao/casvfs-hotupdate-cpp`（基线 `4e1454f`）
> 目标读者：负责方案推演、真实数据模拟与代码落地的执行 Agent

---

## 1. 背景与核心目标

当前 Step 3 分片采用静态哈希分桶（`src/ingest.cpp` 中的 `BLAKE3(virtual_path) % group.buckets`）：

- **现象**：在真实两版数据（`v261128` 44.6 GB / 37 片 → `v261204` 1.7 GB delta）上，块级复用率达 96.6%，但 37 片子清单镜像 **100% 变化**（56.7 MB），`standard` 客户端每次升级需重下 ~24 MB 清单。
- **根因**：子清单目前已经是确定性封包（`sub.version = 0`，AAD 为 `"shard:<id>:key<kid>"` 不含版本号，nonce 由 BLAKE3 确定性派生）且 Delta 模式已支持未变分片零字节复用（`src/ingest.cpp:1162-1183`）。100% churn 的真正原因是路径哈希把同一时期新增的文件均匀打散进所有桶（赠券收集效应），导致每个桶几乎必然命中变动文件。
- **目标**：引入**动态追加分桶（`grow` 模式）**——历史旧桶写满即冻结，新提交的关联文件顺序落入尾桶（head bucket），旧文件默认粘性留在原桶；从而让未改动的历史旧桶保持 `shard_chunk_id` 不变，直接命中现有零字节复用逻辑。

### 关键约束（零客户端改动）

- **客户端 C++ VFS、线格式（`RootManifest` / `Sub-Manifest`）、C ABI、Unity C# 绑定均无需改动**。
- 现有所有 Step 3 不变量保持不变：
  1. 每个 `virtual_path` 在一次发布中只属于唯一一个分片；
  2. 单个分片内只允许一种 `key_id`；
  3. 总分片数不超过 `kMaxShards = 4096`，单个 `shard_id` 不超过 128 字节；
  4. 相同输入 + 相同上一版必须产出字节级完全一致的分桶与 `shard_chunk_id`（确定性构建）。

---

## 2. 接口与配置设计

### 2.1 `ShardGroup` 扩展（`include/casvfs/ingest.hpp`）

```cpp
enum class ShardBucketPolicy : uint8_t {
    FixedHash  = 0, // 现有行为：BLAKE3(virtual_path) % buckets
    AppendOnly = 1, // 新增：粘性保留旧归属，新文件顺序追加到尾桶，满 max_files_per_bucket 开新桶
};

struct ShardGroup {
    std::string       name;
    std::vector<std::string> tags;              // 空 => fallback 组
    uint32_t          buckets = 1;              // FixedHash 模式下的固定桶数
    ShardBucketPolicy policy  = ShardBucketPolicy::FixedHash;
    uint32_t          max_files_per_bucket = 0; // AppendOnly 模式下的单桶文件数上限（建议 2000–5000）
};
```

### 2.2 CLI 与配置文件语法（`tools/casvfs_cli.cpp` / `tools/casvfs_ingest.cpp`）

保持原有语法 100% 兼容，新增 `:grow:<max_files>` 形式：

```text
# 静态哈希（保留）
--shard main:main:16
--shard package:*:8

# 动态追加分桶（新增）
--shard main:main:grow:4000
--shard package:*:grow:3000

# 推荐与冷热分组组合使用（高频小配置/脚本独立小桶，冷资源动态追加）
--shard hotfix:config,script:1
--shard main:main:grow:4000
```

- `ShardProfile` 无需改语法：`--profile standard:hotfix,main` 写组名时，自动展开为本次发布中该组实际产出的全部非空分片 ID。

### 2.3 桶号命名与固定位宽

**必须固定位宽**（建议 3 位起 `main_000`、`main_001` ... `main_999`，超过 999 自动 4 位，或直接固定 4 位 `main_0000`）：

- 现有 `shard_id_for` 按 `group.buckets > 100 ? 3 : 2` 动态切换位宽；动态分桶下桶数会跨过 100，若切位宽会导致 `main_00` → `main_000` 全部改名、历史桶瞬间 100% 失效。
- 校验 `is_valid_shard_name` 时预留 `"_0000"`（5 字节），组名上限 123 字节（或保持 124 字节配 3 位宽 `000`–`999`，单组 1000 桶 × 4000 文件 = 400 万文件已远超上限）。

---

## 3. 核心算法设计

### 3.1 从上一版恢复归属表（无需外部状态库）

> **实现关键点**：目前 `IngestOptions` 里 `previous_manifests` 是扁平的 `std::vector<Manifest>`，子清单的 `shard_id` 信息在 `load_previous_manifest_chain()` 返回时已经丢失了。

需要在 `IngestOptions` 中补充上一版（最新且 `version != opts.version` 的分片发布）的分片映射，例如：

```cpp
struct PreviousShardSnapshot {
    std::string shard_id;
    uint32_t    key_id = 0;
    Manifest    manifest;
};
// IngestOptions 新增（可由 load_previous_manifest_chain 自动填充）：
std::vector<PreviousShardSnapshot> previous_tip_shards;
```

打包启动时（仅当存在 `AppendOnly` 组且 `previous_tip_shards` 非空）：

1. 遍历 `previous_tip_shards`，使用 `opts.envelope_keys` 中对应 `key_id` 的密钥调用 `open_envelope()` 解开每个子清单；
2. 建立两张只读表：
   - `prev_file_owner[virtual_path] = { shard_id, bucket_index, key_id }`
   - `prev_group_max_bucket[group_name]`（记录上一版该组出现过的最大桶号）
   - `prev_bucket_key[shard_id] = key_id`
3. **容错边界**：若某片上一版私有分片缺密钥无法解开：
   - 若该片属于 `AppendOnly` 组，应直接报错拒绝（打包机缺密钥会丢失粘性归属，静默降级会导致整片重排）；
   - 若属于 `FixedHash` 组，无需解开。

### 3.2 分桶归属决策流程（单次 `run_ingest` 内）

假设输入文件集合 `files` 已按 `virtual_path` 字典序排好（现有逻辑已保证），且每个文件已确定其 `primary_tag`、目标 `ShardGroup` 以及规则匹配的 `key_id`：

1. **阶段 1：粘性继承（Sticky Assignment）**
   - 对每个属于 `AppendOnly` 组 `g` 的文件 `f`：
     - 查 `prev_file_owner.find(f.virtual_path)`；
     - 命中且满足三个条件：
       1. 旧 `shard_id` 属于当前组 `g`（匹配前缀 `g.name + "_"` 且后缀为合法桶号）；
       2. 旧桶号未与其它组冲突；
       3. 桶内 `key_id` 兼容（该桶本轮尚未被其它 `key_id` 占用，且若旧桶有 `prev_bucket_key` 则一致）；
     - 满足则**直接归入旧 `shard_id`**，并累加该桶本轮文件计数 `bucket_count[shard_id]++`。
     - 不满足（全新文件、tag 变更跨组、或 `key_id` 变更如私有转公开）则放入 `unassigned[group_index]`。

2. **阶段 2：尾桶追加（Append-to-Head）**
   - 对每个 `AppendOnly` 组 `g` 的 `unassigned[group_index]`（保持 `virtual_path` 字典序）：
   - 按 `(group_index, key_id)` 维护各自的当前尾桶游标 `head_bucket`：
     - 若组内该 `key_id` 在上一版存在最大桶号 `last_b`，且本轮 `bucket_count[last_b] < g.max_files_per_bucket` 且 `key_id` 兼容：从 `last_b` 继续填满；
     - 否则开启新桶 `next_bucket_id++`（全组共享一个单调递增的 `next_bucket_id = prev_group_max_bucket[g.name] + 1`，**绝不复用中间被删空的旧桶号**）。
   - 每放入一个文件，若 `bucket_count[head] >= g.max_files_per_bucket`，则置空 `head`，下一个文件触发 `next_bucket_id++` 开新桶。

3. **阶段 3：清理空桶与上限校验**
   - 文件数为 0 的历史桶自然跳过（不写入 `root.shards`，与现有 `if (sb.files.empty()) continue;` 一致）；
   - 校验最终非空总分片数 `<= 4096`，超限则在发布前报错（不会污染已有产物）。

### 3.3 `PackMode::Base` 与桶整理（Compaction）

| 模式 | 默认分桶行为 | 说明 |
|---|---|---|
| `PackMode::Delta` | 严格粘性 + 尾桶追加 | 保证未改动旧桶 0 字节复用，绝不重排旧桶 |
| `PackMode::Base`（默认） | 沿用上一版粘性归属（若有 `--prev-manifest`） | 切基线时老玩家升级仍能复用大部分未变旧桶，减少清单下载 |
| `PackMode::Base` + `--repack-shards` | 忽略上一版归属，按 `virtual_path` 顺序从 `000` 重新紧密切桶 | 季度/半年大整理用，回收删空碎片桶、重置桶号 |

---

## 4. 推演与模拟实验清单（给推演 Agent）

在写正式代码前，建议先写一个独立 Python 模拟脚本，直接读取真实两版（`v261128` → `v261204`）的文件列表与改动清单，对比 4 种配置：

| 对比方案 | 配置示例 | 重点观测指标 |
|---|---|---|
| A. 现状基线 | `--shard main:main:16`（FixedHash） | 变动分片数 / 37、Delta 镜像总字节、`standard` 客户端需下清单字节 |
| B. 调细静态桶 | `--shard main:main:64`（FixedHash） | 桶数翻 4 倍后的镜像总大小与热修放大倍数 |
| C. 纯动态追加 | `--shard main:main:grow:4000` | `v261204` 新增 vs 修改老文件分别脏了多少桶、旧桶 0 字节复用率 |
| D. 冷热分组 + 动态追加 | `--shard hotfix:config,script:1 --shard main:main:grow:4000` | 周更（1.7 GB）与小热修（改 10 配置 + 加 50 新资源）两种场景的清单下载量 |

**推演需回答的 3 个量化问题**：
1. 在 `v261128 → v261204` 真实改动中，有多少比例的改动是**新增文件** vs **修改已有老文件**？（若大量老文件跨多个旧桶被零星修改，需评估这些老文件是否属于可提取到 `hotfix` 组的固定路径前缀/后缀。）
2. `max_files_per_bucket` 取 `2000` / `4000` / `6000` 时，单片子清单压缩后体积与总分片数的最佳平衡点在哪里？
3. 连续模拟 10 个版本迭代后，总分片数和空洞率（平均每桶存活文件数 / `max_files_per_bucket`）增长到多少，多久需要跑一次 `--repack-shards`？

---

## 5. 开发落地与验收测试清单

### 涉及文件
- `include/casvfs/ingest.hpp`：`ShardBucketPolicy`、`ShardGroup` 字段、`PreviousShardSnapshot`、`IngestOptions::previous_tip_shards`、`repack_shards`。
- `src/ingest.cpp`：`load_previous_manifest_chain` 填充 `previous_tip_shards`；`shard_id_for` 固定位宽；`run_ingest` 两阶段分桶分配与单 `key_id` 校验；`ShardProfile` 动态展开。
- `tools/casvfs_cli.cpp` / `tools/casvfs_ingest.cpp` / `tools/cli_config.hpp`：解析 `--shard <g>:<tags>:grow:<N>` 与 `--repack-shards`。
- `docs/casvfs_tag_and_manifest_v2_design.md`：补充动态追加分桶策略与"加密只管解析、不管传输/校验/GC"硬不变量。

### 必过回归用例（`tests/test_casvfs.cpp`）
1. **新增文件不污染旧桶**：v1 装满 `main_000`（`max_files = 4`），v2 新增 2 个文件 → 产出 `main_001`，断言 `main_000` 的 `shard_chunk_id` 与 `remote_pack_id`/`remote_offset` 与 v1 完全一致（0 字节复用）。
2. **修改老文件粘性留原桶**：v2 仅修改 `main_000` 中 1 个文件、不动 `main_001` → 仅 `main_000` 变化，`main_001` 零字节复用。
3. **跨 `key_id` / 跨组迁移**：v2 将一个私有文件改为 `key_id = 0`（或改 tag 跨组）→ 从旧桶摘除、进入新组尾桶，不触发双 key 冲突，客户端切换版本后可正常读取。
4. **删空旧桶不复用桶号**：v2 删除 `main_000` 全部文件并新增文件 → `main_000` 从 `root.shards` 消失，新文件进入 `main_002`（不复用 `000`）。
5. **确定性构建**：同一输入 + 同一上一版连续打两次，root 与全部子清单字节级恒等。
6. **`--repack-shards` 基线重整**：`PackMode::Base` + `repack_shards = true` 合并碎片桶并从 `000` 重新编号；端到端 `sync` + `activate` + `gc` 全通。
