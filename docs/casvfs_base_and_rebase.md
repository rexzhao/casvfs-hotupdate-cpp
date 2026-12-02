# CASVFS Base / Rebase 模型设计

本文档定义 casvfs 发布侧的 **base（基线）与 delta 保留模型**，以及 `casvfs_cli pack` 的
rebase 交互。目标：让 CDN 保留量有上界、让「哪个包能删」变成机械判断、让老客户端的
路由规则可判定。

现状（`main` 分支 `adf7898`）不需要修改磁盘格式、清单格式或客户端存储布局；改动集中在
打包校验、发布元数据与 CLI。

---

## 1. 问题

当前 delta 清单的每个块记录 `remote_pack_id`，而**未变更块的位置是从历史清单继承的**。
后果：

```
v1=full(v1 自包含) → v2 delta → v3 delta(prev 只传 v2)
                                ↑ v3 的 plan 仍引用 pack 1
```

即「把基线提到 v2」并不能让 pack 1 变成可删——只要 v2 的清单里还有指向 pack 1 的块，
删除 pack 1 就会让「本地缺这些块的客户端」下载失败。**任何按 tag 部分同步过的客户端都可能
缺这些块**，所以这不是理论风险。

实测：客户端 v1 升级到最新版本，若 pack 2 已删，直接失败：

```
Failed to open local CDN pack: ./cdn/cdn_pack_v0002.bin
```

于是运维只有两个选择：永不删包（CDN 无限增长），或者删包并接受老客户端失败。缺一个
中间状态。

---

## 2. 核心不变量

设 base 为 `(B, P_base)`：版本 `B`、其自包含 pack `P_base`。

> **不变量 Inv**：对任何已发布的清单 `M_v`（`v ≥ B`），
> `∀ dp ∈ M_v.download_plan : dp.remote_pack_id ∈ {P_base} ∪ {pack(v') : B < v' ≤ v}`

三条充分条件：

1. **`M_B` 自包含**：`∀ dp ∈ M_B.download_plan : dp.remote_pack_id == P_base`；
2. **只从 base 之后继承**：构建 `M_v` 时传入的 `--prev-manifest` 全部满足 `version ≥ B`；
3. **位置继承不改写**：块位置取自「最近的、包含该块的历史清单」。

由 (1)：`M_B` 里每个块都指向 `P_base`；由 (3)：任何在 `B` 之前就已存在的块，其位置在任何
后继清单中都保持 `P_base`；只有 `B` 之后新增的块指向各自的 pack。故 Inv 成立。

**Inv 的直接收益**：保留集合 = `{P_base} ∪ {pack(B < v' ≤ now)}`，其余任意删。

关键推论：**任意版本的客户端都能直接使用最新一份 delta 清单**，包括停得比 base 还早的。
Inv 已经保证这份清单引用的 pack 全在保留集合里：base 之前就已存在的块位置收敛到 `P_base`，
base 之后的块在各自己的 pack 里。所以「客户端版本 < base」本身不是问题——
有问题的只是**去拉早于 base 的旧清单**（那些清单会引用已删的 pre-base pack）。

### 破坏 Inv 的三种操作（必须被拒绝）

| 操作 | 后果 |
| --- | --- |
| 把 **delta** 清单当 base | `M_B` 的 plan 仍指向 base 之前的 pack，Inv 前提 (1) 不成立 |
| `--prev-manifest` 传入早于 B 的清单 | 把 base 之前的块位置带进新清单 |
| rebase 时改 `salt` | `chunk_id` 全变，所有块无法复用，等于全量重下（且 base 失去意义） |

第三种不是格式错误而是**语义自杀**，必须显式拒绝（现有 `--allow-salt-change` 只能用于
明确知道后果的场合，不能与 rebase 同时使用）。

---

## 3. 发布元数据

### 3.1 `base.json`（新增，与 `release_v*.json` 同级）

```json
{
  "base_version": 201,
  "salt_id": 1,
  "chunking": {"min": 32768, "avg": 131072, "max": 524288},
  "manifest": "manifest_v0201.bin",
  "pack_id": 201,
  "pack": "cdn_pack_v0201.bin",
  "pack_bytes": 41950241,
  "chunks": 305,
  "self_contained": true
}
```

* `base.json` 不存在 = 未启用 base 模型（行为与今天完全一致，向后兼容）。
* `self_contained` 由打包时校验得出，值恒为 `true`（写 `false` 的文件视为无效）。

### 3.2 `release_v*.json` 增加 `base_version`

```json
{
  "version": 205,
  "base_version": 201,
  "salt_id": 1,
  ...
}
```

宿主据此分发**清单**（不涉及客户端版本判断）：默认下发最新一份 delta；`full` 是全新安装的
快路径与兜底（见 §5）。`base_version` 用来告诉宿主「多旧的清单已经不可用」，而不是用来
决定该客户端能否走 delta。

---

## 4. `pack` 的 base / delta 交互

> **状态**：`--pack-mode base|delta`、`base.json`、以及**按 `base.json` 截断历史链**已实现。
> 仍待实现：§4.3 回填、§4.4 物化、§5.3 `verify`、§6 `retain`。

### 4.1 建立新 base：`pack --pack-mode base`

```bash
# 一次 rebase 发布：本次版本成为新 base
casvfs_cli pack --in ./assets_v201 --out ./cdn --version 201 \
                --salt "$SALT" --key "0:$PUB" --pack-mode base
```

行为：

1. 产出自包含包（所有块的 `remote_pack_id` == 本次 pack id），清单与包都落在 `--out`，文件名不带后缀；
2. 写入 `base.json`（`base_version` / `salt_id` / `chunking` / `manifest` / `pack` / `pack_bytes` / `chunks`）；
3. `release_vNNNN.json` 写 `"mode": "base"`，且**不写** `base_versions`（它不依赖历史）；
4. `--prev-manifest` 可选，只影响复用统计（base 包恒自包含）。

### 4.2 后续版本：`pack --pack-mode delta`

```bash
casvfs_cli pack --in ./assets_v202 --out ./cdn --version 202 \
                --salt "$SALT" --key "0:$PUB" --pack-mode delta --prev-manifest ./cdn
```

行为：

1. 只把「历史清单里没有的块」写进包，其余在 `download_plan` 里指向历史 pack；
2. `release_vNNNN.json` 写 `"mode": "delta"` 与 `base_versions`（本清单还依赖的历史版本）；
3. 截断：`--prev-manifest <dir>` 会读该目录的 `base.json`，只收录 `version >= base_version` 的
   清单；显式传早于基线的清单文件直接报错。这正是 Inv 条件 (2)「只从 base 之后继承」的落地。

### 4.3 不改清单、只改元数据：回填 base（可选，Phase 2）

历史 CDN 里**已经存在**某版本的 full 时，不必重新打包：

```bash
casvfs_cli pack --out ./cdn --rebase-version 201     # 复用已发布的 base 清单（待实现）
```

校验该清单自包含后写 `base.json`。适用于「回填 base」或在已有发布线上启用本模型。

### 4.4 从历史 delta-only 生成 base（可选，Phase 3）

若历史只有 delta（没有对应 full），可用块拷贝生成自包含包，**不需要资源目录**：

```bash
casvfs_cli pack --out ./cdn --rebase-version 201 --materialize --from ./cdn   # 待实现
```

实现要点：按 `M_201.download_plan` 逐块从各历史 pack 读取密文并写入新 pack，**不改
`chunk_id`/`enc_key`**（`chunk_id == BLAKE3(ciphertext)`，密文可原样搬运，无需解密或
重新压缩）。产出的 full 清单复用原信封，仅重建 `download_plan`。

---

## 5. 客户端侧

`plan` / `sync` 本身**不需要任何改动**：算法只看「目标清单 − 本地块索引」，与客户端版本无关。

### 5.1 分发规则：按「清单是否可用」分，不按客户端版本分

Inv 保证最新 delta 清单引用的 pack 全在保留集合里，所以：

* **任何版本（含早于 base）的客户端，直接用最新 delta 清单即可完成增量更新** —
  它缺的块要么在 `P_base`，要么在窗口内的某个 pack，全都在线；
* 只有**去拉早于 base 的旧清单**才会 404（那些清单引用已删的 pre-base pack）。

因此宿主不需要 `if client_version < base_version` 这类分流：

```
deliver release_v<latest>.delta      # 默认，适用于任何已有内容的客户端
deliver release_v<latest>.full       # 全新安装：单包、少 ranges；也是兜底
```

实测：base = v2，删掉 pre-base 的 `cdn_pack_v0001.bin`，停在 v1 的客户端直接拉 v4 的 delta：

```
Ranges Fetched: 3 (786528 B)；activate 后 6 个文件全部哈希一致
```

### 5.2 `full` 与 `base` 的角色

`full` 不再承担「老客户端路由」职责，它只剩三个用途：

1. **全新安装的快路径**：单包顺序读，ranges 最少（聚类后老玩家也能享受同样的连续性，见
   `docs/casvfs_cli.md` 的「full 包尾部聚类」）；
2. **兜底**：某个 pack 意外丢失、或被人工删除时，用它重新对齐；
3. **在窗口内提前裁剪**：若为了省空间把 `(base, now]` 里的某些 pack 也删了，那么缺这些块的
   客户端只能走 `full`——这是**裁剪**造成的，不是 base 本身造成的。

### 5.3 诊断（可选）

* `plan` / `sync` 在本地版本**低于清单的 base_version** 时不应提示「你必须改用 full」
  （那是错的）。只有在**清单或 pack 缺失**不可用时才需要报错，而这类错误已经由
  `Failed to open ... pack` 精确报出。
* 可选新增 `casvfs_cli verify --store <dir> --manifest <path> [--cdn <dir>]`：预检缺失块的
  `remote_pack_id` 是否都在给定 CDN 目录里存在，用于发布流水线做门禁。这是唯一值得加的东西。

## 6. 保留期计算

新增命令（或 `pack` 的 `--print-retention` 输出）：

```bash
casvfs_cli retain --cdn ./cdn --serve-from 201
```

输出「必须保留 / 可删除」两段：

```
Base: v201  (manifest_v0201.bin -> cdn_pack_v0201.bin, 40.0 MB)

Must keep:
  cdn_pack_v0201.bin   base pack (delta clients fetch base-era chunks from it,
                       and new installs fetch everything from it)
  cdn_pack_v0202.bin   delta v202
  cdn_pack_v0203.bin   delta v203

Deletable (no retained manifest references them):
  cdn_pack_v0001.bin .. cdn_pack_v0200.bin
```

规则：取 `[base_version, now]` 内每份清单（含 base 的 full 清单）的 `remote_pack_id` 并集，
再并上 `base.json` 的 `pack_id`；不在集合内的均可删。**base 的 full 清单与 pack 不能删**：
它既是 delta 客户端的块来源，也是全新安装的入口。

---

## 7. 迁移与回滚

### 7.1 从现状启用

1. 选一个**已发布且自包含**的版本作为首个 base（`--pack-mode both` 的产物都满足）；
2. 选中后直接 `pack --pack-mode base`（或后续的回填能力）写 `base.json`；
3. 之后按 §4.2 打包；
4. 执行一次 `retain`，核对要删的包与「仍在服务期的客户端版本」不冲突后再删；
   按期保留集合删除不需要任何客户端路由配合——旧客户端用最新 delta 照样能更新。

若首个 base 选不出来（历史全是 delta），先跑 §4.4 的 `--materialize`。

### 7.2 回滚

`base.json` 是纯元数据：把旧版本的值写回去，即回到旧 base。**在删除旧 pack 之前**，回滚是
无损的；删除之后只能回滚到新 base（客户端重新走 full 或重新下载已删的 pack）。

建议保留**上一个 base 及其窗口内的 pack** 至少一个观察期（例如一次发版），再执行最终删除。

### 7.3 salt 约束

`base.json` 记录 `salt_id`。`pack` 在启用 base 模型时，若本次 `salt_id` 与 `base.json`
不一致 → **报错**（不提供覆盖开关）。轮换 salt 必须在没有存量客户端的前提下单独处理，
届时 `base.json` 与所有历史一起重置。

---

## 8. 验收矩阵

| 项 | 断言 |
| --- | --- |
| rebase 产出 | 新 base 清单的 `∀dp.remote_pack_id == pack_id` |
| 位置收敛 | rebase 后打 v=B+2，其清单引用集合 ⊆ `{P_base, pack(B+1), pack(B+2)}`，且不含任何 `< B` 的 pack |
| 过滤 | `--prev-manifest <dir>` 含早于 base 的清单时被丢弃并在摘要中列出 |
| 拒绝 | 显式传早于 base 的清单 → 非零退出 |
| 拒绝 | `--rebase` 配 `--pack-mode delta` → 非零退出 |
| 拒绝 | 把 delta 清单设为 base（`--rebase=<v>` 指向非自包含清单）→ 非零退出 |
| 拒绝 | rebase 时 `salt_id` 与 `base.json` 不符 → 非零退出 |
| 客户端 | 停在任何版本（含早于 base）的客户端用最新 delta 清单都能完成更新；只有拉取早于 base 的旧清单才会失败 |
| 保留 | `retain` 输出与手工计算一致；按其输出删除后，窗口内所有版本的 delta 仍可完成 |
| 回归 | `base.json` 不存在时，全部行为与今天一致（含确定性、`--pack-mode both` 双产物） |

测试分布：不变量与过滤用 `tests/test_casvfs.cpp` 的库级用例（解码 `download_plan` 断言
`remote_pack_id` 集合）；CLI 交互（退出码、提示文本、`retain` 输出）走
`test_cli_filtered_sync_end_to_end` 同款的 `CASVFS_CLI_BIN` 端到端测试。

---

## 9. 成本与取舍

| 维度 | base 模型前 | base 模型后 |
| --- | --- | --- |
| CDN 保留上界 | 无界（依赖链无限向后延伸） | `P_base` + 窗口内 delta，可预测 |
| 推进 base 的成本 | — | 一份自包含包的上传（≈ 项目体积）；可复用已有 full 免重打 |
| 客户端分发 | 宿主自行判断，易错 | 默认发最新 delta 即可；`full` 只用于新装/兜底 |
| 老客户端（< base） | delta 硬失败，原因难查 | 同样可以用最新 delta，因为缺块都在 `P_base` + 窗口内 pack |
| 格式兼容 | — | 清单格式、分卷、keyring、`subscriptions.bin` 全不变 |

**唯一新增的成本是「每个 base 一份自包含包」。** 因此 rebase 频率应按 CDN 预算决定，
典型为每月一次或每 N 个版本一次。rebase 间隔**不影响客户端能否走 delta**，只影响
「可以删掉多少历史 pack」。

---

## 10. 实施顺序

1. **Phase 1（元数据 + 校验）**：`base.json`、`release_v*.json` 的 `mode`/`base_versions`、`--pack-mode base|delta`、
   `--prev-manifest` 过滤与 Inv 校验、`retain`。**不涉及块拷贝与格式变更**，可独立上线。
2. **Phase 2（回填）**：复用已发布的 base 清单，不重新打包。
3. **Phase 3（物化）**：`--materialize` 从历史 pack 拷贝块生成 base。
4. **Phase 4（客户端）**：`plan/sync` 的 base 提示、`verify` 门禁。

Phase 1 完成即可获得全部保留期收益；2/3 只是降低启用门槛（免重打、支持 delta-only 历史）。
