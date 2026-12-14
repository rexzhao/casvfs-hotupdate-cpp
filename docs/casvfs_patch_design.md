# CASVFS Patch 热修机制设计

本文描述 **CMNF fmt 12 / CSUB fmt 1 / CPAT fmt 3 / CLOC fmt 1** 的 SubManifest / RootManifest / SubPatch / LocalBundle 结构与运行时语义。若与代码冲突，以代码为准；改代码时请同步改本文。

---

## 0. 定位：Patch 是文件表的差量，不是另一套存储

一个 patch 只回答一个问题：**「从版本 A 到版本 B，哪些文件变了」**。

它不携带新的存储模型，不引入第二套索引，也不改变磁盘布局。客户端收到 patch 后做的事，和收到一份新 manifest 完全一样——换掉文件表。区别只在于它挂在已挂载的版本上，而不是替换掉它。

三个由此推出的结论，贯穿全文：

1. **patch 是单 `key_id` 维度的差量，不耦合其他信封。** 活动信封（`key_id != 0`）独立成 `SubManifest`，未改动时跨版本零重传、零重下；主包（`key_id = 0`）按 patch 链增量更新。
2. **磁盘始终只有一份 `current_manifest.bin`（`CLOC` fmt 1）。** `activate_target()` 仅在内存叠加 patch 链（`casvfs_mounted_version()` 返回 tip 版本，但重启回退到落盘基线）；`activate_target_persist()` 把有补丁且已解锁的 `SubManifest` 合并、未打补丁/锁着的 `SubManifest` 原样保留，原子写回单份 `current_manifest.bin`，重启后无需重放补丁，且零 `current_patches.bin`。
3. **本地合并结果属于客户端本地状态。** `activate_target_persist()` 或 `casvfs_target_manifest()` 产出的 `CLOC` / 合并后 `SubManifest`（标记 `kLocalSubFlagMerged`）其 `pack_table` 为并集且由客户端本地重新封装，字节与 BLAKE3 哈希**刻意不同于** CDN 上发布的 `manifest/` 与 `submanifest/` 对象。

为什么不能对密文做二进制差量：每个 chunk 都用 `derive_content_key(envelope_key[key_id])` 派生出的密钥加密，改一个字节，整块密文和 `chunk_id` 全变。bsdiff 那类算法在这种输入上退化成「全量」。所以在**明文文件边界**上做差量是唯一有意义的位置，而「文件是否变了」用 chunk id 序列判定——移动了位置但内容没变的块，仍然算没变。

---

## 1. 线格式

### 1.1 四种线格式

```
1. RootManifest  manifest/<32hex>.bin  (CDN 轻量版本索引)
├── magic "CMNF", fmt_ver = 12, version, salt_id
└── submanifests[]                     按 key_id 严格升序唯一
    └── { key_id, sub_version, sub_bytes, sub_blake3(32B) }

2. SubManifest   submanifest/<32hex>.bin  (CDN 独立子清单，单 key_id 自包含)
├── magic "CSUB", fmt_ver = 1, key_id, sub_version, salt_id
├── pack_table[]                       该 key_id 自己引用的分卷子集 { pack_hash(16B), byte_size, flags }
├── download_plan[]                    位置表 { chunk_id(32B), LEB128(remote_pack_idx, remote_offset, comp_len) }
└── envelope                           plain_flags + plain_raw_len + AEAD(tag_table + FileEntry[])
                                       AAD = "sub:v<sub_version>:key<key_id>" + meta + plan_hash

3. SubPatch      patch/<32hex>.bin  (CDN 单 key_id 热修补丁)
├── magic "CPAT", fmt_ver = 3, key_id, base_version, target_version, patch_id, salt_id
├── pack_table[]                       补丁新块所在分卷子集
├── download_plan[]                    补丁新块位置表
└── envelope                           AEAD(delete_count + sorted deleted_paths[] + tag_table + FileEntry[])
                                       AAD = "subpatch:v<base>-v<target>:p<id>:key<key_id>" + meta + plan_hash
                                       （deleted_paths 在密文内，零明文路径泄露）

4. LocalBundle   <store>/current_manifest.bin  (客户端本地单文件状态)
├── magic "CLOC", fmt_ver = 1, version, salt_id
└── entries[]                          按 key_id 严格升序唯一
    └── { key_id, local_flags (bit0 = kLocalSubFlagMerged), sub_bytes, raw CSUB v1 bytes }
```

每个 `key_id` 拥有独立的 `SubManifest`（含独立的 `pack_table` 子集与 `download_plan`）。当一次发版未触动某个活动信封（且其块在冻结卷中未搬迁）时，其 `sub_version` 与 `submanifest/<32hex>.bin` 逐字节不变：CDN 零重传、客户端零重下，并且客户端在没有该活动密钥的情况下仍可通过 `activate_target_persist()` 原样保留该加密 `SubManifest`。

此外，跨信封文件迁移（如 `key_id = 20101 -> 0` 或 `0 -> 20101`）受 **按 `key_id` 隔离的墓碑作用域** 保护：`SubPatch` 的 `deleted_paths` 只删除同一 `key_id` 下原有条目，绝不误删已迁入另一 `key_id` 的同名文件。

### 1.2 download_plan 条目与 ChunkRef

位置表条目采用手写规范 LEB128 varint：

```
chunk_id(32) + LEB128{remote_pack_idx, remote_offset, comp_len}
```

`remote_pack_idx` 索引当前 `SubManifest` 或 `SubPatch` 自己的 `pack_table[]`（每项含 16B `pack_hash`、varint `byte_size` 与 1B `flags`）。非规范 varint、越界索引、超出 `byte_size` 的区间与未知保留位均在反序列化期直接拒收。

ChunkRef 线上 9 字节：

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

### 2.0 威胁模型与信任边界

本库使用对称加密（ChaCha20-Poly1305）与内容哈希（BLAKE3），**线格式内不含非对称发布者签名**。接入前必须明确以下边界：

- **发布者认证由宿主负责**：`key_id = 0` 是公开基线密钥，对称 AEAD 只证明“持有该密钥的一方写入”，不证明“官方发布者写入”。能篡改 CDN / 镜像或劫持明文链路的攻击者可以伪造一份 `key_id = 0` 的信封及对应密文块并通过所有内部校验。宿主必须通过可信通道获取 `release_vNNNN.json`，在将下载到的 manifest / patch 交给 `casvfs_target_create()` / `casvfs_target_add_patch()` 之前，使用 `casvfs_blake3()` 校验 `manifest.blake3` 与 `patches[].blake3`（或对清单与补丁执行外层非对称验签）。
- **防降级（Anti-rollback）由宿主负责**：`activate_target()` 允许激活任意合法版本以支持线上应急回滚，不强制版本号单调递增；若业务需要防降级，应由宿主在激活前校验目标版本号。
- **密钥撤销立即生效**：`remove_key(key_id)` 会清零密钥材料、清空明文 LRU 缓存，并使该 `key_id` 下已打开的文件句柄失效（不影响其他 `key_id` 的旧句柄及正常版本热切）。

### 2.1 AAD 绑定

信封的 AAD 由 `envelope_aad_with_meta()` 构造，覆盖：

| 内容 | 为什么 |
|---|---|
| `sub:v<sub_version>:key<key_id>` / `subpatch:v<base>-v<target>:p<id>:key<key_id>` | 防止跨版本、跨步、或 SubManifest 与 SubPatch 之间的信封重放与混装 |
| `plain_flags`、`plain_raw_len` | 防止改压缩参数骗出超大解压缓冲 |
| **`download_plan` 每行的 `(chunk_id, comp_len)` 有序摘要** | 位置表是明文，它决定 `plan_pos` 指向哪个块；被改写或换序必须验证失败 |

**刻意不绑定** `remote_pack_id` / `remote_offset`：那是「这个块从哪台机器取」，换 CDN、加镜像不该需要重签清单。谎报它只会让下载失败，不会让一个已验证的块被重定向到错误内容。

patch 的信封用 `patch_envelope_aad(base_version, target_version, patch_id, key_id)`，与 `SubManifest` 的 `submanifest_envelope_aad(sub_version, key_id)` 互不相同，两者绝不能互换。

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
| **同一 manifest 内 key_id 不重复** | 两个信封 = 两份竞争的位置表 |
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

这是核心边界。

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

### 3.4 Patch 链激活与持久化生命周期

```
casvfs_activate_target(eng, target)           内存覆盖层激活：
     ↓                                        - current_version_ = target.tip_version()
     ↓                                        - current_base_version_ 保持磁盘 CLOC 版本，same_base 不重写磁盘
     ↓                                        - revert_patch() 回到 current_base_version_；重启后补丁消失

casvfs_activate_target_persist(eng, target)   合并并原子落盘：
     ↓                                        - 已解锁且有补丁的 key_id 合并为本地 SubManifest（kLocalSubFlagMerged）
     ↓                                        - 未打补丁的 SubManifest（无论是否持有密钥）原样保留
     ↓                                        - 单文件原子写回 <store>/current_manifest.bin（CLOC fmt 1），清空 applied_patches_
     ↓                                        - 重启直接处于 tip 版本、零补丁重放、GC 安全保活新块并回收旧基线死块
```

`casvfs_target_manifest(eng, target, buf, cap, &out_len)` 仅在内存序列化上述合并后的 `CLOC` fmt 1（支持 `cap == 0` 查询长度，缓冲区不足返回 `CASVFS_ERR_INVALID_ARG` 且零部分写入），便于宿主自行校验或离线导出；它与 `activate_target_persist()` 一样，产出的是**客户端本地状态**，其内容与哈希不同于 CDN 上的 `manifest/<32hex>.bin` 或 `submanifest/<32hex>.bin`。

### 3.5 GC 的逐信封判定

```
封套状态                          处理
─────────────────────────────────────────────────────
解开了（在 file_table_ 里）        按 keep_filter 决定；不匹配的块可回收
没有密钥（locked）                 整个 plan 保活
有密钥但认证失败（damaged）        整个 plan 保活（只限这一封）
```

判定是局部的：一个损坏的活动锁，不该让整个可发行业务的块都收不回来。

这也是为什么 GC 现在**不做任何解密**：判定所需的两个事实（有没有密钥、认证是否失败）在建表时就记录好了。在持有状态写锁的情况下重解一遍 20 万文件的表，是纯粹的浪费。

另外，在活跃更新会话期间（`begin_update_session()` 到 `end_update_session()` 之间），`run_gc()` 会直接拒绝执行（C ABI 返回 `CASVFS_ERR_BUSY`），避免正在下载、尚未激活的目标版本或补丁块被并发 GC 误回收；压缩搬迁存活块时会复算 `BLAKE3(ciphertext) == chunk_id`，拒绝将磁盘静默位翻转的坏块洗白进新卷。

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
casvfs_cli make-patch --from ./cdn/manifest/<hash_v100>.bin \
                      --to   ./cdn/manifest/<hash_v101>.bin \
                      --out  ./cdn --key-id 0 --patch 1 --key 0:<hex>
```

构建时仅需要目标 `--key-id`（默认 `0`）的密钥，不依赖其他活动信封的密钥。产物内容寻址为 `patch/<32hex>.bin`。

### 4.3 与 SubManifest 的关系

每个 `SubPatch` 的 `base_version` 必须等于目标 `key_id` 当前 `SubManifest` 的 `sub_version`（或前一步补丁的 `target_version`）。通过 `casvfs_target_set_root()` 切换目标 `RootManifest` 后，`ReleaseTarget::validate()` 会校验每个 `key_id` 最终版本都与新 `RootManifest` 对齐，且未标记 `kLocalSubFlagMerged` 的未打补丁 `SubManifest` 与 `RootManifest` 声明的 `sub_blake3` 一致。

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

---

## 6. Canonical Content Hash

回答一个问题：**两份安装的内容是不是同一份**——不管内容是怎么到的。

```
compute_envelope_content_hash(key_id, entries)   // 单个信封
compute_view_content_hash(envelope_hashes)       // 已解锁视图
```

两者都在 `manifest.cpp` 实现，打包器和运行时共用，因此不可能各自漂移。

**排除**任何传输/打包元数据：`remote_pack_id`、`remote_vol_id`、`remote_pack_kind`、
`remote_offset`、`plan_pos`、`Manifest::version`、`PatchManifest::patch_id`、AAD。镜像搬迁
或把同一份内容拆成不同数量的分卷，都不能改变结果。

**包含** `virtual_path`、`raw_size`、规范化后的 tag 集合、以及每个块的 `chunk_id` /
`raw_offset` / `raw_len` / `comp_len` / `flags`。两处归一化：空 tag 列表等于 `{kDefaultTag}`
（路由时就是这个含义，否则行为相同的两个文件会算出不同摘要）；tag 排序去重（同一集合换个书写
顺序仍是同一集合）。

域分离前缀 `casvfs:env_content:v1` / `casvfs:view_content:v1` 是纵深防御——两种输入结构本就
不同，前缀只是保证将来改了任一种编码时两者仍不会相遇。

运行时分信封只统计**仍有已发布文件**的 `key_id`。因此某次 patch 删掉某信封的最后一份文件后，
该 `key_id` 从 map 中消失——这正是让打过补丁的客户端与从未有过那些文件的全新 release 相一致的
原因。
