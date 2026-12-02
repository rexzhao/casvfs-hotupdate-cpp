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
> `retain`（§6）与 `verify` 也已实现，见 `docs/casvfs_cli.md` 的 3.13 / 3.14。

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

### 4.3 重新指定基线：直接改 `base.json`

不需要专门的命令。`base.json` 就是 8 行明文，低频的运维动作直接编辑它：

* 误删了 `base.json` → 按 §3.1 的格式重写一份，`base_version` / `pack_id` / `pack` 填那个仍然
  自包含的版本；
* 刚切了新 base、旧包还没删，想把基线拨回去 → 把 `base_version` 等字段改回上一个 base。

两种操作都发生在「旧产物还在」的前提下；随着下一次 `retain` 执行，被拨回去的 base 会重新
进入必须保留的集合。

> 曾经设想过 `pack --rebase-version`（只改元数据）和 `--materialize`（从历史 pack 拷贝密文造出
> 自包含包）。前者省下的只是编辑 8 行 JSON；后者只在「历史从未发布过自包含包」时才需要，
> 而那时用当前资源打一次 `--pack-mode base` 更直接。两者都不值得给 `pack` 增加分支与校验逻辑。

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

### 5.3 `verify`：把「pack 缺失」提前到发版时

`casvfs_cli verify --manifest <path> [--cdn <dir>]` 逐 pack 检查存在性与字节区间覆盖，三类问题
（`MISSING` / `TRUNCATED` / `UNREADABLE`）返回非零。它把客户端那句
`Failed to open local CDN pack` 提前到发布环节。

与 `retain` 的分工：`retain` 决定「留哪些」，`verify` 证明「留下的够用」。

另外，`plan` / `sync` 不要因为本地版本低于 `base_version` 就提示「改用 full」——按 §5.1，
那个提示是错的；真正不可用时 `Failed to open ... pack` 已经把文件名说清楚了。

---

## 6. `retain`：列出可安全删除的历史 pack

**为什么需要**：删包目前靠人读 `base_versions` 和继承关系推理，而这条链很长（一份 delta 清单
可能引用好几代之前的 pack）。算错一次就是客户端 404。

```bash
casvfs_cli retain --cdn ./cdn
```

输出「必须保留 / 可删除」两段：

```
Base: v201  (manifest_v0201.bin -> cdn_pack_v0201.bin, 40.0 MB)

Must keep:
  cdn_pack_v0201.bin   base pack（delta 客户端取基线块 + 全新安装的入口）
  cdn_pack_v0202.bin   delta v202
  cdn_pack_v0203.bin   delta v203

Deletable (no retained manifest references them):
  cdn_pack_v0001.bin .. cdn_pack_v0200.bin        合计 1.8 GB
```

规则：

1. 起点是 `base.json` 的 `base_version`；没有 `base.json` 时退回目录里最老的清单；
2. 取 `[base_version, now]` 内**每份**清单（含 base 自己的清单）的 `remote_pack_id` 并集，
   再并上 `base.json` 的 `pack_id`；
3. 目录里不在集合内的 `cdn_pack_v*.bin` 即为可删，连同其字节数一起报出。

注意：

* **base 清单与 base pack 永远不能删**：前者是全新安装的入口，后者是 delta 客户端取基线块的地方
  （老版本客户端缺的块都收敛在这里，见 §2）；
* 只读命令，不要自带 `--delete`；输出交给发布脚本或人工核对后执行；
* 与 `verify` 的分工：`retain` 决定「留哪些」，`verify` 证明「留下的够用」。

## 7. 迁移与回滚

### 7.1 从现状启用

1. 用当前资源打一次 `pack --pack-mode base`，它同时产出自包含包并写 `base.json`；
2. 之后按 §4.2 打包增量；
4. 执行一次 `retain`，核对要删的包与「仍在服务期的客户端版本」不冲突后再删；
   按期保留集合删除不需要任何客户端路由配合——旧客户端用最新 delta 照样能更新。

若历史一路是 delta、没有自包含包，直接按上面第 1 步打一次 base 即可——不需要把旧内容物化，
因为 base 包只描述**当前版本**的内容，历史 delta 在 baseline 切换后本就可以退役。

### 7.2 回滚

`base.json` 是纯元数据：把旧版本的值写回去，即回到旧 base。**在删除旧 pack 之前**，回滚是
无损的；删除之后只能回滚到新 base（客户端重新走 full 或重新下载已删的 pack）。

建议保留**上一个 base 及其窗口内的 pack** 至少一个观察期（例如一次发版），再执行最终删除。

### 7.3 salt 约束

`salt` 一变，`chunk_id`/`enc_key` 全变，复用归零——base 模型的所有收益都建立在这条之上。
**当前没有针对 `base.json` 的 `salt_id` 一致校验**：它靠人保证，一旦打错，下一次
`--prev-manifest` 打包会因 `salt_id` 不匹配而报错（`--allow-salt-change` 可绕过，别用）。

轮换 salt 必须在没有存量客户端的前提下单独处理：届时 `base.json` 与所有历史一起重置，
相当于重新开一条内容线。

---

## 8. 验收矩阵

| 项 | 断言 |
| --- | --- |
| rebase 产出 | 新 base 清单的 `∀dp.remote_pack_id == pack_id` |
| 位置收敛 | rebase 后打 v=B+2，其清单引用集合 ⊆ `{P_base, pack(B+1), pack(B+2)}`，且不含任何 `< B` 的 pack |
| 过滤 | `--prev-manifest <dir>` 含早于 base 的清单时被丢弃并在摘要中列出 |
| 拒绝 | 显式传早于 base 的清单 → 非零退出 |
| 客户端 | 停在任何版本（含早于 base）的客户端用最新 delta 清单都能完成更新；只有拉取早于 base 的旧清单才会失败 |
| 保留 | `retain` 输出与手工计算一致；按其输出删除后，窗口内所有版本的 delta 仍可完成 |
| 回归 | `base.json` 不存在时，全部行为与今天一致（含确定性、单目录单清单单包） |

测试分布：不变量与过滤用 `tests/test_casvfs.cpp` 的库级用例（解码 `download_plan` 断言
`remote_pack_id` 集合）；CLI 交互（退出码、提示文本、`retain` 输出）走
`test_cli_filtered_sync_end_to_end` 同款的 `CASVFS_CLI_BIN` 端到端测试。

---

## 9. 成本与取舍

| 维度 | base 模型前 | base 模型后 |
| --- | --- | --- |
| CDN 保留上界 | 无界（依赖链无限向后延伸） | `P_base` + 窗口内 delta，可预测 |
| 推进 base 的成本 | — | 一份自包含包的上传（≈ 项目体积）；rebase 频率就是这笔开销的频率 |
| 客户端分发 | 宿主自行判断，易错 | 默认发最新 delta 即可；`full` 只用于新装/兜底 |
| 老客户端（< base） | delta 硬失败，原因难查 | 同样可以用最新 delta，因为缺块都在 `P_base` + 窗口内 pack |
| 格式兼容 | — | 清单格式、分卷、keyring、`subscriptions.bin` 全不变 |

**唯一新增的成本是「每个 base 一份自包含包」。** 因此 rebase 频率应按 CDN 预算决定，
典型为每月一次或每 N 个版本一次。rebase 间隔**不影响客户端能否走 delta**，只影响
「可以删掉多少历史 pack」。

---

## 10. 实施顺序

全部完成：

1. `--pack-mode base|delta`、`base.json`、`release_v*.json` 的 `mode`/`base_versions`；
2. `--prev-manifest` 按 `base.json` 截断历史链；
3. `retain`（§6）与 `verify`（§5.3）两个只读运维命令。

模型本身不再有待实现的项。如果将来需要，唯一值得考虑的增强是让 `retain` 直接输出可执行的
删除脚本，或在 `verify` 里加 `--hash` 逐块校验密文——两者都不改变现有行为。
