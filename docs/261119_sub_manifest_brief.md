# 261119 发布输入现状与 Sub-Manifest 方案讨论（交接说明）

这份说明是给外部评审者看的：它假设你**没有**本仓库的任何上下文。目标是让你能独立判断
「Sub-Manifest / 分片清单」该怎么落，而不是复述某个结论。

仓库：`F:\work\casvfs-hotupdate-cpp`（GitHub `rexzhao/casvfs-hotupdate-cpp`），`main` 分支
`7024204`。C++17，一个只读 CAS VFS 库 `CasVfs` + CLI `casvfs_cli`。

---

## 1. 这套系统是什么（一句话版）

离线把资源目录切块（FastCDC）→ 每个块单独 AES-GCM 加密 → 密文按 `chunk_id = BLAKE3(密文)`
去重 → 拼成 CDN 上的 `cdn_pack_vNNNN.bin` → 文件名/Tag/每块密钥全部锁在 manifest 的 AEAD
信封里。客户端只拿 manifest，按需从 pack 里 Range 取块，落到本地分卷 `vol_XXXX.dat`。

关键点：**客户端永远只需要一份清单文件**（今天）。

---

## 2. `build/261119` 里有什么

```text
build/
  common.conf              # 跨版本共享：salt / 信封密钥 / FastCDC 参数（不能改）
  261119/
    build.conf             # 这一版的打包意图（当前写法跑不通，见 §3）
    tag.txt                # 250755 行的「虚拟路径 = tag」白名单，pack --file-list 的输入
```

`build/cdn/` **不存在** —— 261119 从来没有真正打过包，所以现在没有任何 v3 清单样本。

`build/store/current_manifest.bin` 是 7,820,482 字节的 **fmt_ver=1** 旧清单（11 月 30 日），
当前代码（要求 `fmt_ver=3`）**读不了它**，不能拿来当基准。

真实资源在 `D:\vfs\update\261119`（WinFsp 挂载点，约 25 万文件 / 49.8 GB，打包极慢，
任何实验都必须用小子目录，不要跑全量）。

### 2.1 `build/261119/build.conf` 原文

```ini
include = ..\common.conf

[pack]
in        = D:\vfs\update\261119\
out       = ..\cdn
version   = 261119
pack-mode = base
file-list = tag.txt

[phase:1]
tags = "download"
name = "download"

[phase:2]
tags = "dynamic"
name = "dynamic"

[phase:3]
exclude_tags = "dynamic,download,main"
name = "package"

[phase:4]
tags = "main"
name = "main"
```

意图很清楚：把一版内容拆成 4 个包（download / dynamic / package / main）分别产出。

### 2.2 这个写法为什么不行（全部实测过，不是推测）

| 写法 | 实测结果 |
| :--- | :--- |
| `[phase:N]` 段落 | 配置解析只认 `[global]` 和与命令同名的段落（`[pack]` 等）。`[phase:1]` **静默忽略**，不报错也不生效 |
| `name = "download"` | `Config error: build.conf:13: unknown option 'name'` —— `name` 不是任何选项，**整份配置直接失败** |
| `exclude_tags`（下划线） | `Config error: unknown option 'exclude_tags'` —— 必须是 `exclude-tags` |
| `tags = "download"`（带引号） | 引号**不剥**，tag 名变成 `"download"`（含引号），一条都匹配不上（`kept 0 of N`） |
| 四次运行同 `version` 同 `out` | 第二、三次**覆盖**第一次：`manifest_vNNNN.bin`、`release_vNNNN.json`、`base.json` 同名，最后只剩最后一个阶段的内容（实测：前一阶段的文件与块彻底消失） |

最后一条是本质性的：**清单名按 version 定，包名按 pack_id 定**。所以「一个版本 = 一份
清单」是当前格式的硬约束，四个阶段抢同一个文件，改名 `--pack-id` 只会多出几个孤儿包。

---

## 3. 数据的真实形状

`tag.txt` 由 `scripts/gen_tag_filelist.py` 从 `D:\vfs\update\261119\packagelist.txt`
（709 个 tag 的 JSON）生成，并合并 `downloadlist.txt.txt`（60,974 条按需下载文件）：

```bash
python scripts/gen_tag_filelist.py -i D:/vfs/update/261119/packagelist.txt -o tag.txt
```

统计（每行恰好一个 tag，实测 250,755 行全部是单 tag）：

| 组 | 文件数 | 字节 | 来源 |
| :--- | ---: | ---: | :--- |
| `main` | 130,021 | 12.18 GB | packagelist |
| `download` | 60,974 | **18.20 GB** | 完全来自 `downloadlist.txt.txt`，**不在** packagelist 里 |
| `dynamic` | 11,294 | 6.48 GB | packagelist 里 flag==1 的文件，**retag** 而来（原本属于别的 tag） |
| 其余 708 个 tag | 48,466 | 8.39 GB | packagelist，长尾（`pet` 6996、`home` 2380、`anniversary2024` 1938……） |
| **合计** | **250,755** | **45.25 GB** | |

两个容易搞错的点：

1. `downloadlist.txt`（无 `.txt.txt`）是 **UnityFS 二进制**，不是 JSON；JSON 是
   `downloadlist.txt.txt`。生成脚本的自动探测已经固定取后者，别改。
2. `dynamic` 不是 packagelist 里的 tag，是把带 flag 的文件从原 tag **抽出来**重命名的结果；
   `download` 是合并进来的。这两步以前在「选择之后」执行，所以 `--tags dynamic` 会报
   `unknown tag`。**已在 `059956f` 修好**：先合成、后选择。

---

## 4. 现在格式的物理边界（决定方案空间）

1. **一个版本一份清单**：`manifest_vNNNN.bin`。没有官方途径把一版内容拆到多个清单。
2. **CDN pack 是裸密文拼接**：`remote_offset`/`comp_len` 指向载荷本身，**没有**帧头
   （44B 帧头只存在于本地 `vol_XXXX.dat`）。
3. **一把 key = 一个信封**：`src/ingest.cpp` 的 `env_groups` 只按 `key_id` 分组。部署只配
   一把 key 的话，**整份清单的所有文件条目压缩+加密成一个 blob**。客户端要读一个文件，
   必须拥有整个 blob（AEAD 要求完整密文）。
4. **清单体积构成**（字节数直接来自 `src/manifest.cpp`，不是猜的）：

   | 项 | 每单位 |
   | :--- | :--- |
   | `download_plan` 每条 | 48 B（32B chunk_id + 4B pack_id + 8B offset + 4B comp_len） |
   | 文件条目内部每块 | 41 B（4B plan_index + 32B enc_key + 4B raw_len + 1B flags） |
   | 每个文件 | ~46 B + 路径长度 + 32B file_hash + 2B tag 下标 |
   | 固定头 | 24 B |

   `file_hash`(32B/文件) 与 `enc_key`(32B/块) 是随机数，**压不动**；压缩对这部分的收益接近 0。

5. 用上面这张表 + 本数据的计数估算（未压缩上界，压缩后约 −10%~20%）：

   | 清单范围 | 文件 | 估算体积 |
   | :--- | ---: | ---: |
   | 全量 250,755 文件 / ~345k 块 | | **~40 MB** |
   | 只含 `download` | 60,974 | ~18 MB |
   | 只含 `dynamic` | 11,294 | ~5.5 MB |
   | `main` + 其余（排除 dl/dyn） | 178,487 | ~31 MB |

   对比：现在那种旧 v1 清单只有 7.8 MB —— v3 变大主要是格式成本（每文件 32B hash、
   每块 32B enc_key），不是数据变多。

6. **客户端持久化**：`current_manifest.bin` / `rollback_manifest.bin` 各存**一个**
   `Manifest`（`serialize_manifest`）。运行期也只有 `current_manifest_` 一个成员。

---

## 5. 代码里已实现 / 未实现

**已实现（可直接用）**

- `pack --pack-mode {base,delta}`，产物 `manifest_vNNNN.bin` + `cdn_pack_vNNNN.bin` +
  `base.json`（base 模式）+ `release_vNNNN.json`
- `pack --file-list <path>`：严格白名单，`<虚拟路径> [= tag,tag]` 一行一条
- `pack --tags a,b` / `--tag-prefix x` / `--exclude-tags g*`：按 tag 选择文件（`9582dc5`）
- `--prev-manifest`：版本链 + **尾部聚类**（上一版已有的块排前段、新增块排尾段）
- `verify --manifest ... [--cdn dir]`、`retain --cdn dir`（保留/可删判定）
- 清单 `fmt_ver=3`：`tag_table` + 每文件 tag 下标
- 运行时：`subscribe_tag` / `pin_file` / `compute_missing_chunks(SyncFilter)` /
  `is_file_ready` / `subscriptions.bin`（含预留的 `prefetch_shards[]` 字段）

**未实现（Step 3，全空）**

- `RootManifest`（`"CRMN"`）、`shard_id`、`shard_mode`、`shard_chunk_id`
- `set_download_profile`、`prefetch-shard`、分片 GC 标活
- 代码中这些符号**一个都不存在**（`grep` 验证过）

设计文档 `docs/casvfs_tag_and_manifest_v2_design.md` 的 §3 已有 Step 3 的完整规格，
§3.4 是这次读代码后的收口（见 §7）。

---

## 6. 方案空间（供讨论，未定稿）

### A. 每个阶段各自独立产物（今天就能做）

每个阶段给自己的 `out` / `version` / `pack-id`，各生成各的清单。

- 优点：零改动；`download`/`dynamic` 本来就不属于客户端版本清单，天然适合。
- 缺点：每包各自一条版本线，`prev-manifest` 要各指各的上一版；**同一版本拆包做不到**。

### B. 一次运行、多包输出

`run_ingest` 按 tag 分桶，把新块写进多个 `cdn_pack_vNNNN.bin`，清单里每个块用
`remote_pack_id` 指向自己所属的包（**格式已支持**，客户端已经按 `remote_pack_id` 取块）。

- 需要改：`IngestOptions` 加分桶、`base.json`/`release.json` 的单 `pack_id` 变 `packs[]`、
  base 自包含校验改逐包、`retain`/`verify` 适配。
- 成本：中等（~300–500 行 + 测试），收益是「一版多包」但**清单仍是单体**。

### B′. 后处理切包

先打一个大包，再用 `casvfs_cli split` 按 tag 组切文件并重写清单偏移。

- 优点：不碰 ingest，可反复跑。
- 缺点：多一遍全量读写（45 GB）。

### C. 不切包，切清单（Sub-Manifest）——**我们倾向这条**

- `download`/`dynamic` 用 A 模型独立托管（它们本来就不该进版本清单）。
- 版本清单按 tag 组拆成多个「分片清单」，每片有自己的 `download_plan`/`tag_table`/信封；
  外加一个 < 32 KB 的 `RootManifest` 只列出分片元数据。
- 数据块**完全不切**：同一个 pack 里，不同分片的 plan 指向不同偏移，共享块可以同时被多个
  分片的 plan 引用（不复制字节）。
- 收益：客户端只订阅 `download` 时拉 ~18 MB 分片清单而不是 ~40 MB 全量；未改动的分片
  `shard_chunk_id` 不变 → 零下载。这才是「sub manifest」真正解决的问题。

| 方案 | 改动面 | 客户端收益 | 风险 |
| :--- | :--- | :--- | :--- |
| A | 零（配置/脚本） | 无（节省的是托管面） | 无 |
| B | 库 + CLI 中等 | 无（清单仍是单体） | 中等（retain/base 语义） |
| B′ | CLI 新增子命令 | 无 | 低（多一遍 IO） |
| **C** | **客户端容器重构 + Root 格式 + ingest 分片** | **大（清单从 40MB → 按需）** | **高（但要分阶段做）** |

---

## 7. 读代码后确认的四条事实（会改变规格写法）

1. **`shard_chunk_id` 必须是 `BLAKE3(压缩后的分片镜像)`**，不是明文：客户端
   `commit_downloaded_chunks(verify_hash=true)` 校验 `chunk_id == BLAKE3(落盘字节)`。
2. **AAD 目前由版本号推导**（`"v<ver>:key<kid>"`，`src/vfs.cpp` 的
   `expected_envelope_aad`），而信封接口本身是「AAD 必须由调用方传入」。分片要用
   `"shard:<id>:key<kid>"`，所以**每个挂载的分片必须自带 `shard_id`**，激活路径不能再自己拼。
3. **分片稳定性依赖尾部聚类**：分片清单里每条块带 `(pack_id, offset)`，所以「未改动分片的
   hash 不变」还要求别的分片不能把它引用的块挤到新偏移。这正好是 `--prev-manifest` 尾部
   聚类提供的性质 → **分片模式必须与尾部聚类一起用**。
4. **分片不能靠「合并清单」实现**：信封里的 `plan_index` 是相对各自分片 plan 的局部下标，
   合并需要解密重编号，而未解锁信封根本解不了。

---

## 8. 已经定的决定

- 不实现 `[phase:*]` 语法，配置保持「一次 `[pack]` 一次运行」。
- 分片粒度：**默认按主 tag 分片；小于阈值的 tag 自动并入 `misc`；配置可显式分组覆盖**。
  （理由：709 个 tag 一 tag 一片会产生几百个迷你分片，根清单与请求数都不划算。）
- 分片与尾部聚类绑定（§7.3）。
- 实施顺序：① 客户端容器化（N=1 恒等，产物字节不变）→ ② `RootManifest` 线格式 →
  ③ ingest 分片产出 → ④ 客户端加载 Root → ⑤ profile/prefetch/GC/C ABI。

---

## 9. 想请评审者挑战的问题

1. **根清单位置**：独立小文件 `manifest_vNNNN.root.bin`（客户端可只拉 <32KB 做决策），
   还是也塞进 pack？
2. **`shard_id`** 用公开 tag 名（`core`/`voice_jp`）还是哈希？（设计文档允许公开分片名，
   并明确声明了随之而来的暴露面：分类名可见，文件名/文件数/体积/每块密钥仍锁在信封内）
3. **单文件多 tag 归属**：`out_tags[0]`（简单确定）还是加一个 `shard_resolver` 回调？
   本数据集恰好每个文件只有一个 tag，但格式允许多个。
4. **`pack-mode delta` 与分片能否同用**：能的话 Root 里未变分片要指向历史 pack，
   `retain` 必须不把被 Root 引用的旧包判成可删。
5. **信封粒度是否够**：现在一 key 一信封；分片后是「一 (key, shard) 一信封」。是否需要更细
   （例如按文件数再切），让单文件读取的下载量继续下降？
6. **客户端容器**：把 `current_manifest_` 改成 `{Root, shards[]}`（改动面大但语义干净），
   还是保留单体清单、只把信封切成多片（收益减半，改动小得多）？

---

## 10. 复现命令（都是小的，不会跑 45 GB）

```bash
# 生成 tag.txt（约 1 秒）
python scripts/gen_tag_filelist.py -i D:/vfs/update/261119/packagelist.txt -o tag.txt

# 看 tag 分布 / 可选 tag（现在包含合成的 download、dynamic）
python scripts/gen_tag_filelist.py -i .../packagelist.txt --list-all-tags
python scripts/gen_tag_filelist.py -i .../packagelist.txt --tags dynamic --list-tags

# 小样本打包（key/salt 来自 build/common.conf）
casvfs_cli pack --in ./small --out ./out --version 1 --pack-mode base \
    --salt 722e0072...541cf9 --key 0:d440754b...2322b31 \
    --file-list ./list.txt --tags main

# 校验 / 保留判定
casvfs_cli verify --manifest ./out/manifest_v0001.bin --cdn ./out
casvfs_cli retain --cdn ./out
```

构建（Windows 本机）：

```bash
make clean && make all && make test          # g++ (MSYS2 ucrt64)，37 项 + CLI 配置测试
cmake --build build/msvc --config Release    # MSVC
```

> 环境坑：MSYS 下跑 `build/make/casvfs_cli.exe` 需要 `PATH=/c/msys64/ucrt64/bin:$PATH`，
> 否则 `rc=127` 且**没有任何输出**（缺 DLL）。
