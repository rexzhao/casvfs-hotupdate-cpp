# CASVFS Patch 热修机制设计

本文描述 **fmt 9** 的 Manifest / Patch 结构与运行时语义。若与代码冲突，以代码为准；改代码时请同步改本文。

---

## 0. 定位：Patch 是文件表的差量，不是另一套存储

一个 patch 只回答一个问题：**「从版本 A 到版本 B，哪些文件变了」**。

它不携带新的存储模型，不引入第二套索引，也不改变磁盘布局。客户端收到 patch 后做的事，和收到一份新 manifest 完全一样——换掉文件表。区别只在于它挂在已挂载的版本上，而不是替换掉它。

三个由此推出的结论，贯穿全文：

1. **patch 是覆盖层，不是版本。** 它没有自己的版本号可切，所以 `sync` 拿到一个 patch 就直接 `apply_patch`，不需要 "activate" 这一步。
2. **patch 只活在内存里。** 进程重启后消失，客户端回到 `current_manifest.bin` 描述的那个版本。这是刻意的：磁盘上只有一个真值。
3. **可以不发新 release 就改行为。** 这正是热修的意义——改一个 Lua、换一张图，不必让全量用户重下几 GB。

为什么不能对密文做二进制差量：每个 chunk 都用 `derive_content_key(envelope_key[key_id])` 派生出的密钥加密，改一个字节，整块密文和 `chunk_id` 全变。bsdiff 那类算法在这种输入上退化成「全量」。所以在**明文文件边界**上做差量是唯一有意义的位置，而「文件是否变了」用 chunk id 序列判定——移动了位置但内容没变的块，仍然算没变。

---

## 1. 线格式

### 1.1 三层结构

```
Release manifest_vNNNN.bin
├── version, salt_id
└── envelopes[]                       一个 key_id 一个信封
    ├── key_id, aad
    ├── download_plan[]               ← fmt 9：位置表在信封内
    │   └── { chunk_id, remote_pack_id, remote_offset, comp_len }   48 B
    ├── plain_flags, plain_raw_len
    └── cipher_blob                   AEAD(文件表) ，密钥 = 该 key_id 的密钥

Patch patch_v<base>_p<id>.bin
├── magic "CPAT", fmt_ver, base_version, patch_id
├── deleted_paths[]                   墓碑：这些路径在本 patch 下不可见
└── manifest                         内嵌一个 Manifest（结构同上），version == base_version
```

**fmt 9 的关键变化**：`download_plan` 从 `Manifest` 顶层下沉进每个 `ManifestEnvelope`。原因是 fmt 5 起每个 `key_id` 有独立的内容密钥，chunk id 在不同 key_id 之间本就互斥；顶层表只是把各信封的表串起来，却强制了「全有或全无」——一个没有活动密钥的客户端，无法只预下载那个活动而不拉全部公开资源。

现在 `FileEntry::plan_pos` 是**它自己所属信封**的 `download_plan` 下标。这让「用别的信封的表解析本信封的块」变成不可表达的状态，而不是靠调用方自觉。

### 1.2 ChunkRef 线上 9 字节

```
plan_pos(4) + raw_len(4) + flags(1)
```

`chunk_id` / `comp_len` / `raw_offset` 都不存：

- 前两个在打开信封时，从该信封的 `download_plan[plan_pos]` 还原；
- `raw_offset` 由文件内块序累加得到，并校验 `sum(raw_len) == raw_size`。

### 1.3 文件表（信封明文）

```
tag_count(2) + [tag 字符串...]         每信封一张去重排序表
file_count(4)
file:
  path 字符串 + raw_size(8) + tag_index[](2 each) + chunk_count(4)
  chunk: plan_pos(4) + raw_len(4) + flags(1)
```

Tag 用**索引**而非字符串：一个章节 tag 在两千个文件上重复，只花 2 字节/文件。

明文先 zstd 压缩再进 AEAD。典型的 2 GB 发布清单压缩后约 31 MB。

---

## 2. 安全

### 2.1 AAD 绑定

信封的 AAD 由 `envelope_aad_with_meta()` 构造，覆盖：

| 内容 | 为什么 |
|---|---|
| `v<version>:key<key_id>` | 防止把旧版本的信封挪进新版本（跨版本重放） |
| `plain_flags`、`plain_raw_len` | 防止改压缩参数骗出超大解压缓冲 |
| **`download_plan` 每行的 `(chunk_id, comp_len)` 有序摘要** | fmt 9 新增。位置表是明文，它决定 `plan_pos` 指向哪个块；被改写或换序必须验证失败 |

**刻意不绑定** `remote_pack_id` / `remote_offset`：那是「这个块从哪台机器取」，换 CDN、加镜像不该需要重签清单。谎报它只会让下载失败，不会让一个已验证的块被重定向到错误内容。

patch 的信封用 `patch_envelope_aad(base_version, patch_id, key_id)`，与 release 的 AAD 互不相同，所以两者不能互换。

### 2.2 反序列化校验清单

读取侧的每一项检查都对应一类具体的攻击或损坏：

| 检查 | 拦的是什么 |
|---|---|
| `kMaxChunkRawBytes` = 64 MiB | 解压炸弹：16 字节的块声明 `raw_len = 4 GiB`，读者按声明分配 |
| `kMaxEnvelopePlainBytes` = 256 MiB | 同上，针对整张文件表 |
| 路径 `is_valid_virtual_path` | 路径穿越、NUL 注入、非 UTF-8 |
| tag 非空、无换行/NUL | 破坏 C ABI 的换行分隔列表 |
| `plan_pos < 本信封 plan 大小` | 越界读 |
| `sum(raw_len) == raw_size` | 篡改块链 |
| 同一信封内路径不重复 | 让「哪份生效」取决于信封顺序 |
| **同一 manifest 内 key_id 不重复** | fmt 9 新增：两个信封 = 两份竞争的位置表 |
| flags 保留位为 0 | 读出端与写入端对同一个字节理解不一致 |

---

## 3. 运行时语义（`CasVfs`）

### 3.1 磁盘只有三样

```
<store>/vol_XXXX.dat         块存储，每块 44 B 帧头(Magic+ChunkID+CompLen+CRC32) + 密文
<store>/local_index.bin      ChunkID -> (vol_id, offset, comp_len)
<store>/current_manifest.bin 当前挂载版本
```

没有 `subscriptions.bin`、没有 `pending_manifests/`、没有 `rollback_manifest.bin`、没有 keyring 文件。**订阅是宿主状态，密钥只在内存。**

### 3.2 职责划分：库管机制，宿主管策略

这是 fmt 8 定下、fmt 9 延续的核心边界。

| 库负责 | 宿主负责 |
|---|---|
| 线格式与版本校验 | 什么时候下载、下载哪些 |
| 信封解密与认证 | 密钥从哪来、何时下发 |
| 原子写 `current_manifest.bin` | 「准备好可以挂载了」的判定 |
| 建立 / 替换文件表 | 哪个 tag 属于哪个用户 |
| 选择性 GC 的机制 | 保活策略 |

具体到挂载：`activate_manifest()` **不检查 store 有没有那些块**。它只保证「每个能打开的信封都认证成功」。是否「全下完再挂」由宿主用 `plan_ranges` 决定——因为按 tag 分包进游戏是核心场景（只下 `core` 2 GB，其余边玩边下），要求全量会让它不可用。缺块的文件仍然 fail-closed：能按名字打开，`read_at` 返回错误而不是零值。

### 3.3 `sync` 只下载，`activate` 只挂载

两个动作被刻意拆开：

- `sync` 把块落盘、更新索引，**不挂载**。
- `activate` 独占挂载，原子替换 `current_manifest.bin`。

之前 `sync` 会自动激活首装，为了容忍「只下一个 tag」又给 `activate_manifest` 加过滤参数，导致 mount 语义漂移。拆开之后两者都不再需要 filter 参数。

### 3.4 Patch 的生命周期

```
apply_patch(patch)   合并进内存表：先墓碑，后新增条目
     ↓               （原子：全部信封认证通过才换状态）
current_patch()      查询当前生效的 patch
revert_patch()       丢掉，回到 release 自己的文件表
     ↓
进程重启              patch 消失，重新读 current_manifest.bin
```

`apply_patch` 是**全有或全无**的：任一有密钥的信封认证失败就整体拒绝，install 状态原封不动。这保证了磁盘上的 patch 永远不是半应用的。

文件表重建（`apply_opened_entries_locked`）则**逐信封**进行：能开的信封照常进表，开不了的记进 `applied_patch_unreadable_keys_` 后跳过。一处损坏不该让相邻信封一起消失。

### 3.5 GC 的逐信封判定

```
封套状态                          处理
─────────────────────────────────────────────────────
解开了（在 file_table_ 里）        按 keep_filter 决定；不匹配的块可回收
没有密钥（locked）                 整个 plan 保活
有密钥但认证失败（damaged）        整个 plan 保活（只限这一封）
```

旧实现在 fmt 9 之前用「顶层 plan 减去可见集合」反推，是 release 级的：一个信封坏了，整份 plan 都被保活。现在判定是局部的——一个损坏的活动锁，不该让整个可发行业务的块都收不回来。

这也是为什么 GC 现在**不做任何解密**：判定所需的两个事实（有没有密钥、认证是否失败）在建表时就记录好了。在持有状态写锁的情况下重解一遍 20 万文件的表，是纯粹的浪费。

---

## 4. 离线工具链

### 4.1 库的分层

```
casvfs_shared   crypto, codec, manifest, patch(读/应用), volume_store, vfs, casvfs_c
casvfs_static   以上 + fastcdc, ingest, patch_build
```

客户端永远不打包。把 chunker 和整个 ingest 管线编进 `.so` 是白占手机上每个兆字节和每个导出符号，所以 `casvfs_shared` 只含运行时。`build_patch_between` 同理拆到 `src/patch_build.cpp`。

C ABI（`casvfs_c.h`）本来就只暴露运行时入口，没有 ingest 或 build_patch。

### 4.2 Patch 的构建

```bash
casvfs_cli make-patch --from ./cdn/manifest_v0100.bin \
                      --to   ./cdn/manifest_v0101.bin \
                      --out  ./cdn --patch 1 --key 0:<hex>
```

构建时需要**两个版本所有信封的密钥**——半张表会让墓碑列表隐藏掉 release 仍然拥有的文件，或者漏掉删除。这正是构建方（服务端）该有的能力，客户端没有。

产物命名 `patch_v<base>_p<id>.bin`，一个 patch 一份文件。

### 4.3 与 release 的关系

patch 的 `manifest.version` 必须等于 `base_version`，`apply_patch` 会校验。版本一旦切换，挂着的 patch 立即作废（它描述的是旧版本的文件表）。

---

## 5. 验收测试

`tests/test_casvfs.cpp` 中与 patch / 信封直接相关的用例：

| 用例 | 覆盖 |
|---|---|
| `test_patch_wire_format` | 序列化往返、确定性、AAD 绑定 (base_version, patch_id) |
| `test_patch_equals_release` | 叠 patch 与直接装新版，文件列表与逐字节内容一致 |
| `test_patch_diff_edge_cases` | 全增、全删、空 patch、路径校验 |
| `test_gc_keeps_the_base_release_across_an_applied_patch` | 有 tombstone 时基准版本的块仍保活；未选中的 tag 仍可回收 |
| `test_patch_with_a_damaged_envelope_keeps_the_readable_ones` | `add_key` 给错密钥后，能开的信封条目仍在表里 |
| `test_fmt9_locked_key_ids_plan_exactly_that_envelope` | 按 key_id 精准预下载与其边界 |
| `test_fmt9_plan_is_bound_by_the_aad` | 位置表被改写 / 换序 / 重定位 |
| `test_fmt9_duplicate_key_id_is_rejected` | 同 manifest 内重复 key_id |
| `test_activation_replaces_the_file_table` | 换版本时旧文件不残留（幽灵文件） |

跨语言 / 持久化：`casvfs_durability_tests`（POSIX，含 fsync/rename 包裹）覆盖崩溃后索引与卷的一致性。