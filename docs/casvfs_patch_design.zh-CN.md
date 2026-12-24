# CASVFS Patch 热修与 Sorted-CDC 分片信封架构设计

[English](casvfs_patch_design.md) | 简体中文

本文描述 **CMNF fmt 13 / CPAT fmt 4**（Sorted-CDC 分片信封 + 完全无密钥分片差量补丁）的线格式、密码学边界与运行时语义。若与代码冲突，以代码为准；改代码时请同步改本文。

---

## 0. 定位：仅 2 种线格式、完全无密钥合并、逐字节同构

本架构彻底消除多套容器格式与多层补丁叠加，全库只保留 **2 种线格式**：

1. **`CMNF` fmt 13 (`Manifest`)**：CDN 发布的 `manifest/<32hex>.bin` 与客户端本地落盘的 `<store>/current_manifest.bin` **100% 字节统一**。
2. **`CPAT` fmt 4 (`PatchManifest`)**：覆盖全部 `key_id` 的统一分片差量补丁 `patch/<32hex>.bin`，无明文墓碑（`deleted_paths`）。

由此推出的四个硬性质贯穿全文：

- **完全无密钥构建与合并**：构建单步 Patch、Roll-up Patch，以及客户端合并 `base + patches` 落盘 `current_manifest.bin` 均**不需要任何密钥**、零解密、零重加密。即使客户端未持有某个活动信封的密钥（如 `key_id = 20101`），也能无损完成其增、删、改合并，并让被删文件占用的旧密文块立即退出 `download_plan` 被 GC 回收。
- **逐字节同构与防局部回滚**：客户端合并 `base_manifest + patch` 产出的 `CMNF` fmt 13 字节流与服务端全量打包的 `manifest/<32hex>.bin` **逐字节完全一致**，合并时强制校验 `BLAKE3(serialize(out)) == patch.target_manifest_blake3`。任何篡改分片顺序、或把单个分片替换为旧版本合法密文的局部回滚攻击都会被立即拦截。
- **零明文墓碑**：删除文件仅体现为新分片不再包含该条目，线格式与密文内均彻底消除 `deleted_paths`。
- **运行时单层模型**：`ReleaseTarget` 通过无密钥 `merge_patch()` 折叠为单一 `Manifest`，运行时建表、按需规划与 GC 全部面向单层 `Manifest`（多 `EnvelopeShard`），不再维护多层文件表覆盖逻辑。

---

## 1. Sorted-CDC 分片算法与线格式

### 1.1 Sorted-CDC 确定性分片（零配置）

在 `include/casvfs/manifest.hpp` 中固定三个常量：

- `kShardMinFiles = 128u`
- `kShardAvgMask  = 0x7Fu`（过 min 后 1/128 命中，期望 ~256 文件/片）
- `kShardMaxFiles = 512u`

对同一 `key_id` 下的全部 `FileEntry` 按 `virtual_path`（UTF-8 字节序）严格升序排列后顺序扫描：
- 将 `entries[i]` 加入当前分片 `cur`；
- 计算 `h = BLAKE3(entries[i].virtual_path)`（**严禁将文件内容、chunk 或 tag 纳入切点哈希**）；
- 满足以下任一条件即在 `i` 之后切分：
  1. `i + 1 == entries.size()`
  2. `cur.size() >= kShardMaxFiles`
  3. `cur.size() >= kShardMinFiles && (h[0] & kShardAvgMask) == 0`

小信封（文件数 `<= 128`）自然退化为 1 个分片，无额外开销；在数万文件头部插入/删除单个文件只会影响相邻 1~2 个分片，其余分片边界、明文与密文 100% 保持不变。

### 1.2 `Manifest` 线格式（`CMNF` fmt 13）

```
Manifest (CMNF fmt 13)  —— CDN manifest/<32hex>.bin 与客户端 <store>/current_manifest.bin 完全同构
├── magic "CMNF" (4B) + fmt_ver = 13 (4B) + version (4B) + salt_id (4B)
├── pack_table[]                       按 pack_hash(16B) 严格升序唯一
│   └── { pack_hash(16B), LEB128(byte_size), flags(1B) }
└── shards[]                           按 key_id 非递减排列；同 key_id 内保持 Sorted-CDC 顺序，ShardKey16 全局唯一
    └── EnvelopeShard:
        ├── key_id (4B) + shard_version (4B)
        ├── download_plan[]            { chunk_id(32B), LEB128(remote_pack_idx, remote_offset, comp_len) }
        ├── plain_flags (1B) + file_count (4B) + path_hash (32B) + plain_raw_len (4B)
        └── cipher_blob                12B nonce + AEAD(tag_table + FileEntry[]) + 16B tag
                                       AAD = "shard:v<shard_version>:key<key_id>" + file_count + path_hash + meta + plan_meta_hash
```

### 1.3 分片内容身份 `ShardKey16`

`compute_shard_key(shard, pack_table)` 计算 16 字节内容身份（取 BLAKE3 前 16 字节），依次哈希：
- 域分离前缀 `"casvfs:shard_key:v1"`
- `key_id (LE32)`、`shard_version (LE32)`、`plain_flags (u8)`、`plain_raw_len (LE32)`
- `cipher_blob.size() (LE32)` + `file_count (LE32)` + `path_hash (32B)` + `cipher_blob`
- `download_plan.size() (LE32)`，以及每条 `dp` 的：`dp.chunk_id(32B)` + `pack_table[dp.remote_pack_idx].pack_hash(16B)` + `dp.remote_offset(LE64)` + `dp.comp_len(LE32)`

关键性质：
- **纯追加发版**：`pack_table` 插入新卷导致 `remote_pack_idx` 变化，但未改动分片的 `pack_hash` 与 `remote_offset` 不变 → `ShardKey16` 不变 → Patch 零字节省略；
- **Pack Compaction 搬迁**：老满卷整理导致某块的 `pack_hash` 或 `remote_offset` 变化 → `ShardKey16` 自动变化 → Patch 自动携带更新后的分片（打包端仍复用原 `cipher_blob` 与 `shard_version`，无需重加密）。

### 1.4 `PatchManifest` 线格式（`CPAT` fmt 4）

```
PatchManifest (CPAT fmt 4)  —— CDN patch/<32hex>.bin（覆盖全部 key_id，零明文墓碑）
├── magic "CPAT" (4B) + fmt_ver = 4 (4B)
├── base_version (4B) + target_version (4B) + patch_id (4B) + salt_id (4B)
├── base_manifest_blake3 (32B)         严格绑定基准 CMNF fmt 13 完整字节摘要
├── target_manifest_blake3 (32B)       严格绑定目标 CMNF fmt 13 完整字节摘要
├── target_pack_table[]                目标版本规范排序的 pack_table
├── target_shard_keys[]                目标版本全部分片的有序唯一 ShardKey16(16B) 列表
└── new_shards[]                       仅含 base 中不存在的 ShardKey16 对应完整 EnvelopeShard
                                       按 target_shard_keys 首次出现顺序存放，无未引用冗余分片
```

### 1.5 download_plan 与 ChunkRef

`download_plan` 每行采用规范 LEB128 varint 编码 `(remote_pack_idx, remote_offset, comp_len)`，其中 `remote_pack_idx` 索引 `Manifest::pack_table`（或 `PatchManifest::target_pack_table`）。非规范 varint、越界索引、超出 `byte_size` 的区间与未知保留位均在反序列化期直接拒收。

`ChunkRef` 线上 9 字节：`plan_pos(4) + raw_len(4) + flags(1)`。打开分片时从该分片自己的 `download_plan[plan_pos]` 还原 `chunk_id` 与 `comp_len`，按序累加 `raw_offset` 并校验 `sum(raw_len) == raw_size`。

---

## 2. 无密钥构建、合并与打包端复用

### 2.1 无密钥构建（`src/patch_build.cpp`）

`build_patch_in_memory()` / `build_patch_between()` 不接收任何密钥：
1. 序列化 `from` 与 `to` 计算 `base_manifest_blake3` 与 `target_manifest_blake3`；
2. 计算 `from.shards` 的 `ShardKey16` 集合；
3. 遍历 `to.shards`：依次写入 `target_shard_keys`；若 `ShardKey16` 不在 `from` 集合中，则将其完整 `EnvelopeShard` 写入 `new_shards`；
4. 若 `new_shards` 为空且 `target_shard_keys == base_shard_keys`、`pack_table` 与 `salt_id` 相同，视为零变更跳过写出；
5. 在内存中序列化 `CPAT` fmt 4，先过 `max_patch_bytes` 内存红线门禁（超限不触盘），再原子发布 `patch/<32hex>.bin`。

单步 Patch 与 Epoch Roll-up Patch 完全复用同一逻辑。

### 2.2 无密钥合并（`src/patch.cpp`）

`merge_patch(base, patch, out, why)` 不接收任何密钥：
1. 校验 `base.version == patch.base_version`，序列化 `base` 并验证 `BLAKE3 == patch.base_manifest_blake3`；
2. 为 `patch.target_pack_table` 建立 `pack_hash -> new_idx` 映射；
3. 将 `base.shards`（携带其所属 `base.pack_table`）与 `patch.new_shards` 各自按 `ShardKey16` 建索引；
4. 按 `patch.target_shard_keys` 顺序拼装 `out.shards`；来自 `base` 的复用分片原地按 `old_pack_hash -> new_idx` 重映射 `remote_pack_idx`（找不到对应 `pack_hash` 即失败）；
5. 校验 `out.shards` 满足 `key_id` 非递减规范，设置 `out.version = patch.target_version`、`out.salt_id = patch.salt_id`、`out.pack_table = patch.target_pack_table`；
6. 序列化 `out` 并强制校验 **`BLAKE3(bytes) == patch.target_manifest_blake3`**，不匹配立即拒绝。

### 2.3 打包端分片复用（`src/ingest.cpp`）

`build_pack` 切出新版本各 `key_id` 的 Sorted-CDC 分片后，与上一版本同 `key_id`（同 `salt_id`）的已有分片比对 `(serialized_plaintext_bytes, plan_meta_hash)`（其中 `plan_meta_hash` 为该分片 `download_plan` 中 `(chunk_id, comp_len)` 的有序 BLAKE3）：
- 若完全一致：**直接复用上一版该分片的 `shard_version`、`plain_flags`、`plain_raw_len` 与 `cipher_blob`（保持原 nonce 与密文不变）**，仅按新版本的 `pack_table` 填充 `download_plan` 的 `remote_pack_idx` 与 `remote_offset`；
- 若发生变化：令 `shard_version = opts.version`，重新 AEAD 加密封装。

对历史清单中存在但本次未提供密钥且无匹配输入文件的锁定 `key_id`，打包器会将其历史分片引用的 `chunk_id` 纳入 Stage 2 存活集，重映射 `remote_pack_idx` 后原样保留分片。

---

## 3. 安全与校验清单

### 3.1 威胁模型与信任边界

本库使用对称加密（ChaCha20-Poly1305）与内容哈希（BLAKE3），**线格式内不含非对称发布者签名**：
- **发布者认证由宿主负责**：`key_id = 0` 是公开基线密钥，宿主必须通过可信通道获取 `release_vNNNN.json`，在将 manifest / patch 交给引擎前用 `casvfs_blake3()` 校验 `manifest.blake3` 与 `patches[].blake3`（或外层非对称验签）。
- **分片完整性与防局部回滚**：`CPAT` fmt 4 通过 `base_manifest_blake3` 与 `target_manifest_blake3` 锁定整份目标清单的准确分片序列与 `pack_table`，防止删减、换序或混入旧版本分片。
- **跨分片路径**。有路径清单可在建表时检查重名。无路径清单在加载独立索引时检查重名，锁定分片仍占用编号。
- **密钥撤销立即生效**：`remove_key(key_id)` 清零密钥、清空明文 LRU 缓存并立即失效该 `key_id` 下已打开的文件句柄。

### 3.2 AAD 绑定

加密分片的 AAD 由 `indexed_aad()` 和 `envelope_aad_with_meta()` 构造。
`kPlainKeyId` 标记免密分片，使用同一组元数据和存储载荷计算 BLAKE3 校验值，
只能检测数据损坏。发布者身份仍需由宿主验证。

| 内容 | 为什么 |
|---|---|
| `"shard:v<shard_version>:key<key_id>"` | 绑定最后变更版本与 `key_id`；**不绑分片数组下标**，允许前序增删导致分片移位而密文与 nonce 保持不变 |
| `file_count`、`path_hash` | 绑定文件数及有序路径摘要，允许目标版本重新计算起始 FileId |
| `plain_flags`、`plain_raw_len` | 防止篡改压缩参数制造解压炸弹 |
| `plan_meta_hash`（`download_plan` 每行 `(chunk_id, comp_len)` 的有序 BLAKE3） | 位置表为明文，防止篡改或换序 `plan_pos` 指向的块 |

刻意不绑定 `remote_pack_idx` / `remote_offset`：分卷重排或 Compaction 搬迁块时无需重加密，同时 `ShardKey16` 覆盖了 `(pack_hash, remote_offset)`，确保搬迁后的坐标变化自动被 Patch 传递。

---

## 4. 运行时语义（`CasVfs`）与 C ABI

### 4.1 磁盘布局

```
<store>/vol_XXXX.dat         块存储，每块 44 B 帧头(Magic+ChunkID+CompLen+CRC32) + 密文
<store>/local_index.bin      ChunkID -> (vol_id, offset, comp_len)
<store>/current_manifest.bin 下次启动使用的 CMNF fmt 13 清单（与 CDN 字节完全一致）
```

### 4.2 激活与持久化生命周期

`casvfs_mount_target` 只切换内存视图。`casvfs_persist_target` 将合并后的清单写入可写层，当前读者继续使用原版本。两个操作均允许所有分片锁定。下面两个组合操作还会切换读者使用的版本。

```
casvfs_activate_target(eng, target)           内存覆盖层激活：
     ↓                                        - 无密钥 merge_patch() 算出合并后的 CMNF fmt 13
     ↓                                        - 仅内存挂载合并视图，current_version_ = tip_version()
     ↓                                        - 需要时持久化基准清单，补丁留在内存
     ↓                                        - revert_patch() 回到 current_base_version_；重启后补丁消失

casvfs_activate_target_persist(eng, target)   无密钥合并并原子落盘：
     ↓                                        - 无密钥 merge_patch() 算出标准 CMNF fmt 13（含未解锁信封的增删改）
     ↓                                        - 原子写回 <store>/current_manifest.bin（与 CDN 逐字节一致），清空 applied_patches_
     ↓                                        - 重启直接处于 tip 版本、零补丁重放；未解锁信封中被删文件的旧块立即退出 download_plan 可被 GC 回收
```

`casvfs_target_manifest(target, buf, cap, &out_len)`（4 参数，无需 `engine` 或密钥）直接在内存中折叠并输出与 CDN `manifest/<hash>.bin` 逐字节一致的 `CMNF` fmt 13。

### 4.3 GC 标活规则

- **已解锁分片**：按 `keep_filter` 标活文件块。
- 未解锁分片默认保留，可按 `locked_key_ids` 选择。设置 `select_locked_keys` 并传空列表可全部放弃。认证失败的分片始终保护。
- 挂载补丁时也标记基准版本需要的块。若临时挂载或单独持久化使启动目标与当前基准不同，GC 还会保留启动目标的块。
- **持久化后（`activate_target_persist`）**：`applied_patches_` 为空，仅标活合并后的 `CMNF` fmt 13，旧版本与未解锁信封中被删文件的死块均可直接回收。
- **活跃更新会话期间**：`run_gc()` 返回 `CASVFS_ERR_BUSY`，防止下载中的块被并发回收。

---

## 5. Canonical Content Hash

```
compute_envelope_content_hash(key_id, entries)   // 单个 key_id 全部已解锁分片聚合后的文件集
compute_view_content_hash(envelope_hashes)       // 已解锁视图
```

排除一切传输与分片边界细节（分片划分、分卷位置、`Manifest::version`、`shard_version`、`patch_id`、AAD），仅覆盖规范化后的 `(virtual_path, raw_size, sorted unique tags, chunks)`，确保同内容无论经全量包、增量包还是多步 Patch 链到达，摘要完全一致。
