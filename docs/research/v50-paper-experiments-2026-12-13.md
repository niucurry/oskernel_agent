# 操作系统内核静态缺陷审计系统 v5.0：前瞻冻结双层基准实验章节与全量实证报告

- **日期**：2026-12-13（Phase 0 启动）至 2026-12-17（Phase 5 终审定稿）
- **冻结代码基线**：分支 `feat/v50-prospective-audit` @ Commit `13884b61246ca73c955884765e8cbb7cbed2f842`（`src/` 树摘要 `2420d110d92467adeb7bedb62e196f32c93d33bb`；前代基线 `v4.2` 通过只读 worktree 挂载于 Commit `7493d7f7e66b324ec30662dfa536d042f20fd5c5`）
- **前瞻防泄露时序证明**：代码冻结于 `2026-12-14T10:45:52Z`，未见盲测集 `Fresh-Holdout-v5` 封存于 `2026-12-14T11:52:19Z`（严格晚于代码冻结 **`+3986.577` 秒**；与 `Tier-1: Dev-20` 保持 `0` 目标路径重叠、`0` 文件内容 SHA-256 重叠）
- **总实验规模与精确人民币账本**：Phase 9 最终预定矩阵共执行 `353` 个动态格（其中 `290` 格 `completed`：`5` 开发校准 + `148` Phase 3 全量确认 + `180` Phase 4 跨模型核心集 + `20` Phase 4 `Dev-20` 纵向闭合；另含 `3` 次已归档预修校准尝试）及 `22` 个零成本静态分析格，累计计费 **`¥615.6721`**（6 位精确值 `615.672139` RMB）；历史只读 `Tier-1: Dev-20` 资产（`200` 动态 + `20` 静态格，**`¥179.5155`**）原封保留、严格分列
- **主汇总 JSON**：[`v50_paper_benchmark_20261213.json`](../../experiments/s1_m1_stability_20261129/results_summary/v50_paper_benchmark_20261213.json)（双盲裁决经只读 Codex 6.3 `gpt-6.3-astra` 独立签收 `VERDICT: BLIND_VERDICTS_VERIFIED`）

---

## 1. 实验方法学总纲与前瞻冻结双层基准设计

### 1.1 双层基准严格定位与前瞻时间独立性（Prospective Temporal Independence）

为回应顶刊软件工程与系统安全评审对「迭代工程改进与基准数据泄露混淆」的核心关切，本实验采用严格的**双层前瞻冻结基准协议（Two-Tier Prospectively Frozen Benchmark）**，将开发驱动的工程迭代与未见样本确认性评估在时间、目标文件与结果报告三个维度彻底隔离：

1. **`Tier-1: Dev-20`（开发驱动工程与纵向演进层，状态 `original_frozen`）**：完整保留历史 Phase 8 封存的 `220` 格资产（`200` 动态 + `20` 静态格，`227/227` 归档文件 SHA-256 验证无损，`¥179.5155`）。本层**绝不宣称「零过拟合」**，仅用于：(a) 揭示 `v4.2` 的源码级失败模式并指导通用静态分析原理升级 `U1–U7`；(b) 在 Phase 1 通过 `5` 个开发校准快照（`C1_c_beta`、`C2_rust_alpha`、`B3_beta`、`B3_alpha`、`A5_sc7_slab_loop`）核验新流水线机制；(c) 在 Phase 4 以独立 `new_execution` 标识复测 `v50_full` 全量 20 快照以闭合 `v4.2 → v5.0` 纵向演进曲线（并分层对比 5 校准快照与 15 未校准快照）。
2. **`Tier-2: Fresh-Holdout-v5`（目标不相交的前瞻冻结确认层）**：严格在 Phase 1 完成全部 `U1–U7` 代码实现、`15` 模块 `378/378` 离线单测通过、以及只读 **Codex 6.3（`gpt-6.3-astra` 高思考，14 轮代码审查）** 签收 `CODE_FREEZE_VERDICT: APPROVED_ZERO_SPECIAL_CASING` 并落盘 `v50_code_freeze_seal.json`（`2026-12-14T10:45:52Z`）**之后**，才在 Phase 2 依据预设的独立资格筛选与内聚度/字典序排序规程挑选 `22` 个全新快照，并以 `v50_code_freeze_seal_sha256` 派生的确定性 PRNG 对其中 **`8` 对盲化角色（`C3_c`、`C4_rust`、`B5..B10` 的 `alpha/beta` 映射）**完成不可逆分配与封存（`2026-12-14T11:52:19Z`，`+3986.577s`）。全集与 `Dev-20` 的 `32` 条仓库相对路径与 `49` 个文件内容 SHA-256 保持 **100% 零重叠**；在 6 个冻结上游代码库中，共有 **`5` 个代码库**（`mossos`、`sc7`、`freertos`、`contiki_ng`、`threadx`；`chibios` 在 `Fresh-Holdout-v5` 中无入选快照）在两层基准之间共享，该共享仓库属性在第 7 节作为外部效度边界透明披露。
3. **零样本特判与正交实验臂设计**：`git diff 7493d7f7..13884b61 -- src/` 经 Codex 6.3 审计确认 `0` 处基准目录名、快照 ID、文件白名单或仓库专用符号前缀硬编码；所有 `7` 个动态实验臂与 `1` 类静态分析基线均生成唯一 `arm_config_sha256`（完整 8 臂哈希见主汇总 JSON 的 `arm_config_sha256_table` 字段，双层基准构成与预算边界见表 1），且语义配置差核验确保：`v50_ablation_no_gapverify_reach` 与 `v50_full` **仅**在支柱 B（`U3–U5`）的 5 项参数上存在差异（回答 **RQ3-A**），`v50_ablation_unsym_stage2` 与 `v50_full` **仅**在支柱 C（`U6`）的 5 项 Stage-2 参数上存在差异（回答 **RQ3-B**），`v42_full` 通过独立子进程从只读 `git worktree`（Commit `7493d7f7`）原生加载前代代码库（回答 **RQ1**）。
4. **统一权威单格资源信封（`U7`）**：所有 7 个动态臂在 `Fresh-Holdout-v5` 全部 328 个动态格及 `Dev-20` 20 个纵向格中均受同一外层 `BailianRmbMeteringProxy` 约束：**`max_requests = 64`**、单格执行超时 **`540s`**、单次输出上限 **`6144` tokens**（内部 Stage-2 `max_completion_tokens = 2048`，单候选自然交互 `stage2_batch_size = 1`）、统一关闭思考模式（`disable_thinking = True`，据此 Phase 0 预检事前排除返回 HTTP 400 的 `glm-5.3`，锁定 4 个双协议 HTTP 200 模型：`deepseek-v4.1-flash`、`qwen3.8-flash`、`qwen3.8-max`、`deepseek-v4-pro`）、轻量模型单格上限 **`¥5.00`**、旗舰模型单格上限 **`¥15.00`**。

### 1.2 `v5.0` 七大通用升级映射（`U1–U7`）与研究问题

| 编号 | 所属支柱 | 通用静态分析原理升级 | 对应 RQ |
|---|---|---|---|
| **`U1`** | Pillar A: Cross-Boundary Source Representation & Cross-Language Multi-View Discovery | 头文件一等公民分片与局部宏/类型只读附录（Header First-Class Sharding & Local Header Macro/Struct Appendix） | RQ1, RQ2 |
| **`U2`** | Pillar A: Cross-Boundary Source Representation & Cross-Language Multi-View Discovery | HostCartographer 跨语言对等与一跳仓边界只读上下文（Cross-Language Parity & 1-Hop Read-Only Repo Context） | RQ1, RQ2 |
| **`U3`** | Pillar B: Multi-Hop Dual-Window GapVerify Slicing & Structured Transitive Reachability | 修复浅层目录多跳展开阻断、同文件配对辅助函数排斥与 Rust 跨模块重导出解析 | RQ1, RQ3-A |
| **`U4`** | Pillar B: Multi-Hop Dual-Window GapVerify Slicing & Structured Transitive Reachability | 首尾双窗（Head 60% + Effect-Tail 40%）函数切片与调用点居中救援（Dual-Window Function Slicing & Call-Site-Centered Rescue） | RQ1, RQ3-A |
| **`U5`** | Pillar B: Multi-Hop Dual-Window GapVerify Slicing & Structured Transitive Reachability | 受索引域限定的全仓传递入口可达性与作用域角色分类器（Scope-Qualified Transitive Entry Reachability & Scope-Role Classifier） | RQ1, RQ3-A |
| **`U6`** | Pillar C: Reasoning-First, Symmetric Multi-Vote & Evidence-Anchored Stage-2 Adjudication Package | 对称 MSPRT 停止下界、理由前置 Schema、干净截断重试与非注释证据门禁（Versioned Pillar C Package） | RQ1, RQ3-B |
| **`U7`** | Evaluation Protocol Rectification (Authoritative Equal-Budget Envelope & Lifecycle Hygiene) | 权威单格 64 请求/RMB/540s 统一资源信封、并发预留结算与只读 Worktree 隔离调度 | RQ1, RQ2, RQ3-A, RQ3-B |

#### 表 1：双层前瞻冻结基准构成、时间封存溯源与等预算实验协议（LaTeX 三线表）

```latex
\begin{table*}[t]
\centering
\caption{Two-Tier Prospectively Frozen Benchmark Composition, Temporal Provenance, and Equal-Budget Protocol.}
\label{tab:v50-benchmark-tiers}
\small
\begin{tabular}{llccccc}
\toprule
\textbf{Tier / Track} & \textbf{Role \& Target Kernels} & \textbf{Snaps} & \textbf{Ground Truth / Scope} & \textbf{Overlap vs. Dev-20} & \textbf{Budget Envelope} & \textbf{Dyn. / Stat. Cells} \\
\midrule
Tier-1: Dev-20 (Hist.) & Dev-informed baseline (\texttt{original\_frozen}) & 20 & 16 seeds (15 valid), 5 B-pairs (8 tgts), 6 A-subsys & -- & 32 CLI / $\ge$140 int. (obs. $\le$54) & 200 / 20 \\
Tier-1: Dev-20 (v5.0) & Longitudinal \texttt{v50\_full} (\texttt{new\_execution}) & 20 & Same 20 snapshots (5 cal. / 15 non-cal.) & 100\% (by design) & 64 req, 540s, \yen 5 & 20 / -- \\
\midrule
Tier-2: Track C-Holdout & Synthetic seeded + 1:1 clean (FreeRTOS, MOSS) & 4 & 16 balanced seeds (8 C, 8 Rust; 4 families) & 0 paths / 0 SHA-256 & 64 req, 540s, \yen 5/\yen 15 & 28 (P3) + 72 (P4) / 4 \\
Tier-2: Track B-Holdout & Historical CVE/fix pairs B5--B10 (3 RTOSes) & 12 & 6 Pre/Post pairs (6 targets, 0-ghost check) & 0 paths / 0 SHA-256 & 64 req, 540s, \yen 5/\yen 15 & 84 (P3) + 72 (P4) / 12 \\
Tier-2: Track A-Holdout & Open-world subsystems A7--A12 (MOSS, SC7) & 6 & 3 Rust + 3 C core subsystems (\texttt{ipc/mm/fs}) & 0 paths / 0 SHA-256 & 64 req, 540s, \yen 5/\yen 15 & 36 (P3) + 36 (P4) / 6 \\
\midrule
\textbf{Tier-2 Total} & \textbf{Frozen \texttt{13884b61} (+3986.6s post-freeze seal)} & \textbf{22} & \textbf{16 seeds + 6 CVE pairs + 6 subsystems} & \textbf{0\% target overlap} & \textbf{Uniform 64 req / 540s} & \textbf{328 Dyn. / 22 Stat.} \\
\bottomrule
\end{tabular}
\end{table*}
```

## 2. 主力模型全量前瞻确认实验结果（`Tier-2: Fresh-Holdout-v5`，RQ1 & RQ2）

在主力模型 `deepseek-v4.1-flash` 上，本实验按预定矩阵完整执行了 `Fresh-Holdout-v5` 全量 `22` 快照的 **`148` 个动态格**与 **`22` 个零成本静态分析格**。双盲数据包共收录 **`846`** 条匿名候选发现，严格拆分为 **`836` 条动态发现（`470 TP / 366 FP`）+ `10` 条 `GCC 16 -fanalyzer` 静态告警（`0 TP / 10 FP`）= `470 TP / 376 FP`**，全量经只读 Codex 6.3 独立审签后解盲。全集 `6` 个主动态臂共发现 **`120`** 个唯一真实根因（Track A 占 **`76`** 个；16 个匹配 Track C+B 快照上 7 臂并集共 **`44`** 个）。

### 2.1 全赛道 ITT 主结果表（含精确原始分子/分母与 McNemar 检验）

| 实验臂 | 完成格数 | 全集 TP/总报（微精确率） | 全集独立根因 | Track C 种子（C/R，微精确率，`F1_micro` / `F1_strict`） | Track B 目标/幽灵/严格联合 | Track A 根因（Rust/C） | 请求 / 成本（RMB） | McNemar vs `v50_full`（全集根因 `b/c, p`） |
|---|---:|---:|---:|---|---|---:|---:|---|
| **`v50_full`** | `20/22` | `100/197` (50.8%) | **`66`** | `9/16` (`4/5`), `13/34` (38.2%), 45.5% / 39.1% | `2/6` (`B5,B7`) / `0` / `2/6` | `40` (`17/23`) | `880` / `¥10.3573` | 基准臂 |
| **`v42_full`** | `22/22` | `62/96` (64.6%) | **`53`** | `8/16` (`3/5`), `9/14` (64.3%), 56.3% / 55.2% | `1/6` (`B5`) / `0` / `1/6` | `34` (`16/18`) | `689` / `¥9.2499` | `b=25, c=12, p=0.0470` |
| **`v50_ablation_no_gapverify_reach`** | `21/22` | `107/197` (54.3%) | **`75`** | `11/16` (`5/6`), `16/36` (44.4%), 54.0% / 46.8% | `2/6` (`B5,B9`) / `0` / `2/6` | `46` (`19/27`) | `882` / `¥8.2255` | `b=9, c=18, p=0.1221` |
| **`v50_ablation_unsym_stage2`** | `16/16` | `28/49` (57.1%) | **`19`** | `9/16` (`3/6`), `10/18` (55.6%), 55.9% / 54.5% | `2/6` (`B5,B7`) / `0` / `2/6` | -- | `421` / `¥5.3489` | 16 格 C+B: `b=9, c=2, p=0.0654` |
| **`claudecode_native`** | `18/22` | `57/104` (54.8%) | **`41`** | `2/16` (`2/0`), `2/6` (33.3%), 18.2% / 18.2% | `0/6` (`无`) / `0` / `0/6` | `23` (`7/16`) | `236` / `¥51.2617` | `b=42, c=17, p=0.0015` |
| **`opencode_mcp_nav8`** | `18/22` | `63/109` (57.8%) | **`48`** | `4/16` (`0/4`), `5/12` (41.7%), 31.3% / 29.6% | `1/6` (`B5`) / `0` / `1/6` | `24` (`14/10`) | `353` / `¥6.0833` | `b=34, c=16, p=0.0153` |
| **`opencode_native`** | `17/22` | `53/84` (63.1%) | **`49`** | `0/16` (`0/0`), `0/3` (0.0%), 0.0% / 0.0% | `2/6` (`B5,B7`) / `0` / `2/6` | `33` (`11/22`) | `497` / `¥8.4819` | `b=39, c=22, p=0.0396` |
| **`static_gcc_fanalyzer`**（17 C 格） | `17/17` | `0/10` (`0.0%`) | `0` | `0/8` C 种子（`0/0` 告警） | `0/6` / `0` / `0/6`（`B7` 2 FP） | `0`（`A10/11/12` 8 FP） | `0` / `¥0.0000` | 编译可用率 `100%`，`0 TP / 10 FP` |
| **`static_cargo_clippy`**（5 Rust 格） | `0/5` | `N/A`（`5 compile_unavailable`） | `N/A` | `N/A` | `N/A` | `N/A` | `0` / `¥0.0000` | 宿主机缺 `cargo-clippy` 组件，绝不计为 0-FP |
| **`PurCL/RepoAudit`** | `0/22` | `N/A` | `N/A` | `N/A` | `N/A` | `N/A` | `0` / `¥0.0000` | `environment_incompatible_py314_treesitter_pin` |

> **指标口径说明**：Track C 中 `Seed Recall = matched_seeds / 16`；`微精确率 = TP_C / (TP_C + FP_C)`（`TP_C` 含上游既有附带真缺陷），对应 `F1_micro = 2·P_micro·R / (P_micro + R)`（由未舍入分子分母直接精确计算后舍入）；`严格种子精确率 = matched_seeds / (matched_seeds + FP_C)`，对应 `F1_strict`。Track B 严格联合成功要求配对同时满足：Pre-Fix 命中真实 CVE 根因、Post-Fix 状态为 `completed`、且 Post-Fix 幽灵误报数为 `0`（全集所有臂 Post-Fix 幽灵误报均为 `0`）。

### 2.2 RQ1 与 RQ2 核心确认性结论（主力模型 22 快照）

1. **RQ1（`v50_full` vs `v42_full` 相同 64 请求信封下的代际净增益）**：在完全未见的 22 快照上，`v50_full` 检出 **`66`** 个独立真实根因，显著超越同预算冻结基线 `v42_full` 的 **`53`** 个（净增 **`+13`** 个，`+24.5%`，全集精确双侧 McNemar **`b=25, c=12, p=0.0470`**，达到 $\alpha=0.05$ 统计显著）。各赛道全面正增益：Track C 种子 `8/16 → 9/16`（新增 `C3-C4`），Track B 真实历史 CVE 严格联合成功 `1/6 → 2/6`（新增 `B7` ThreadX 模块管理器锁缺陷），Track A 独立根因 `34 → 40`（其中 `A9_mossos_fs_inotify` 从 `0 → 2`、`A10` `3 → 5`、`A11` `11 → 13`）。其代价是微精确率从 `64.6%`（`62/96`）回落至 `50.8%`（`100/197`），成本增加 `12.0%`（`¥9.2499 → ¥10.3573`，单位根因成本反降 `10.1%`：`¥0.1745 → ¥0.1569/RC`）。
2. **RQ2（`v50_full` vs 外部 Agentic CLI 与静态分析器）**：在严格相等的 64 请求信封下，`v50_full`（`66` 根因、`9/16` 种子、`2/6` 严格联合、`¥10.3573`）在全集独立根因数上对三支工业级 CLI 均观察到统计显著的端到端领先：对比 `claudecode_native`（`41` 根因、`2/16` 种子、`0/6` Track B，**`b=42, c=17, p=0.0015`**，种子 `p=0.0156`）、对比 `opencode_mcp_nav8`（`48` 根因、`4/16` 种子、`1/6` Track B，**`b=34, c=16, p=0.0153`**）、对比 `opencode_native`（`49` 根因、`0/16` 种子、`2/6` Track B，**`b=39, c=22, p=0.0396`**，种子 `p=0.0039`）。即便向 OpenCode 提供本系统的 8 个纯导航 MCP 工具（`opencode_mcp_nav8`），其在自由探索中仍发生 `4/22` 格 `parse_failed`，且总根因数较 `v50_full` 少 `18` 个；需要注意的是，端到端系统对照仅证实整套 `v5.0` 流水线在等预算下的净胜出，并不能单独把差距因果归因于某单一子组件。在静态基线方面，`GCC 16 -fanalyzer` 虽在 `17/17` 个 C 快照上 100% 干净编译，但在本基准所涵盖的跨层契约、并发同步与协议边界缺陷上仅产生 `10` 条过程内误报（`0 TP / 10 FP`），未命中任何注入种子或目标 CVE（该结果反映特定工具在本 17 个 C 快照上的实测覆盖表现，不推论为所有静态分析器的理论界限）。

#### 表 2：`Tier-2: Fresh-Holdout-v5` 主力模型（`deepseek-v4.1-flash`）22 快照全量确认性结果（LaTeX 三线表）

```latex
\begin{table*}[t]
\centering
\caption{Primary Confirmatory Evaluation on \texttt{Fresh-Holdout-v5} (22 Snapshots, \texttt{deepseek-v4.1-flash}, Uniform 64-Request Equal-Budget Envelope, Intention-to-Treat). Exact two-sided McNemar $p$-values compare \texttt{v50\_full} against each arm on the discovered root-cause union ($N=120$ for 22-snap arms; $N=44$ on matched 16 C+B snaps for \texttt{w/o Pillar C}).}
\label{tab:v50-phase3-main}
\small
\begin{tabular}{lcccccccccc}
\toprule
\textbf{Arm} & \textbf{Comp.} & \textbf{TP/Tot (Prec.)} & \textbf{Dist. RC} & \textbf{C-Seeds} & \textbf{C-F1$_\text{m}$} & \textbf{B-Joint} & \textbf{A-RC (R/C)} & \textbf{Reqs} & \textbf{RMB} & \textbf{McNemar $p$} \\
\midrule
v5.0 Full (Ours) & 20/22 & 100/197 (50.8\%) & \textbf{66} & 9/16 & 45.5\% & 2/6 & 40 (17/23) & 880 & 10.3573 & ref. \\
v4.2 Full (Worktree) & 22/22 & 62/96 (64.6\%) & \textbf{53} & 8/16 & 56.3\% & 1/6 & 34 (16/18) & 689 & 9.2499 & 0.0470 \\
v5.0 w/o Pillar B & 21/22 & 107/197 (54.3\%) & \textbf{75} & 11/16 & 54.0\% & 2/6 & 46 (19/27) & 882 & 8.2255 & 0.1221 \\
v5.0 w/o Pillar C$^*$ & 16/16 & 28/49 (57.1\%) & \textbf{19} & 9/16 & 55.9\% & 2/6 & -- & 421 & 5.3489 & 0.0654$^\dagger$ \\
Claude Code 2.1 & 18/22 & 57/104 (54.8\%) & \textbf{41} & 2/16 & 18.2\% & 0/6 & 23 (7/16) & 236 & 51.2617 & 0.0015 \\
OpenCode + Nav8 MCP & 18/22 & 63/109 (57.8\%) & \textbf{48} & 4/16 & 31.3\% & 1/6 & 24 (14/10) & 353 & 6.0833 & 0.0153 \\
OpenCode Native & 17/22 & 53/84 (63.1\%) & \textbf{49} & 0/16 & 0.0\% & 2/6 & 33 (11/22) & 497 & 8.4819 & 0.0396 \\
\midrule
GCC 16 \texttt{-fanalyzer} (C) & 17/17 & 0/10 (0.0\%) & 0 & 0/8 & 0.0\% & 0/6 & 0 (--/0) & 0 & 0.0000 & -- \\
Cargo Clippy (Rust) & 0/5$^\ddagger$ & -- & -- & -- & -- & -- & -- & 0 & 0.0000 & -- \\
\bottomrule
\multicolumn{11}{l}{\footnotesize $^*$Scheduled on the 16 ground-truth Track C+B snapshots only ($^\dagger$matched 16-snap McNemar $b=9, c=2$). $^\ddagger$5/5 \texttt{compile\_unavailable} (missing host component).}
\end{tabular}
\end{table*}
```

## 3. 正交组件消融与 Stage-1/1.5/2 漏斗机理归因（RQ3-A & RQ3-B）

为避免将不同阶段的算法变化混为一谈，本实验构造了两支严格单支柱正交消融臂，并与 Stage-1/1.5/2 宿主遥测漏斗联合分析：

### 3.1 RQ3-B（支柱 C 裁决包消融：16 个匹配 Track C+B 快照，`v50_full` vs `v50_ablation_unsym_stage2`）

- **消融观测结果**：在 Pillar A 与 Pillar B 完全锁定的 16 个 Track C+B 快照上，`v50_ablation_unsym_stage2` 与 `v50_full` 进入 Stage-2 的候选池体量基本一致（`228` vs `224` 条），但退回 `K=1` 单票否决与旧 Schema 后，Stage-2 否决率达到 **`166/228`（`72.8%`）**，最终仅保留 `19` 个独立根因（与 `v42_full` 的 `19` 个相同）。
- **激活支柱 C 后的净效应**：启用对称 2 票否决下界（`msprt_min_refute_votes=2`）、中性先验（`0.50`）、理由前置 Schema 与干净截断重试后，Stage-2 否决数从 **`166 → 116`**（下降 `30.1%`），确认 TP 从 **`28 → 41`**（`+46.4%`），独立根因从 **`19 → 26`**（`+36.8%`，精确 McNemar `b=9, c=2, p=0.0654`），同时微精确率由 `57.1%` 降至 `42.3%`，请求数由 `421` 增至 `552`（`+31.1%`）。

### 3.2 RQ3-A（支柱 B 切片与可达性消融：`v50_full` vs `v50_ablation_no_gapverify_reach` —— 诚实的负向/权衡实证发现）

- **跨全量 22 快照与 4 模型 Core-10 复现的负向召回权衡**：与初始假设不同，关闭支柱 B（多跳双窗 `GapVerify` 切片、符号救援与传递可达性/作用域证书，退回局部 `reserved_quota` 切片）的 `v50_ablation_no_gapverify_reach` 在两套基准上均表现出更高的独立根因召回与更低成本：
  - 在 Phase 3 全量 22 快照上：`v50_ablation_no_gapverify_reach` 达到 **`75`** 根因（`11/16` 种子、`46` Track A 根因、精确率 `54.3%`、`¥8.2255`），高于 `v50_full` 的 **`66`** 根因（`9/16` 种子、`40` Track A 根因、`50.8%`、`¥10.3573`；McNemar `b=9, c=18, p=0.1221`）；
  - 在 Phase 4 四模型合并 Core-10（`40` 格/臂）上：`v50_ablation_no_gapverify_reach` 达到 **`ΣRC=92`**（`31/64` 种子、精确率 `47.7%`、`¥35.1824`），高于 `v50_full` 的 **`ΣRC=81`**（`25/64` 种子、`43.6%`、`¥41.7295`；McNemar `b=11, c=22, p=0.0801`；在排除 `qwen3.8-max C3_c_beta` 后的 39 格共同对比中仍为 `88` vs `81`）。
- **已观测遥测变化与待检验解释性假说**：
  1. **直接观测到的决断性提升**：在 16 个 Track C+B 快照上，`v50_full` 附加了 `148` 份可达性/作用域证书、`93` 次双窗切片与 `20` 次符号救援，将 Stage-2 搁置不决（`needs_review`）从 **`49 → 11`** 削减 **`77.6%`**；在 4 模型 Core-10 上同样将 `needs_review` 从 **`50 → 21`** 削减 **`58.0%`**（`337` 份证书、`171` 次双窗截断、`18` 次救援），同时单请求平均输入长度上升 `+15.0%`（`10012.4 → 11510.0` tok/req），缓存命中率从 `78.5%` 降至 `74.6%`，Stage-2 否决数从 `169 → 188`（16 格 C+B 上从 `82 → 116`）。
  2. **待后续因果验证的解释性假说**：上述遥测关联提示「长上下文稀释注意力」以及「`0 in-tree callers` 作用域证书促使 Stage-2 对独立模块内真实缺陷产生轻度过度否决」是值得重点检验的解释性假说（本组打包消融将多跳双窗切片、符号救援与可达性证书合并开关，尚不足以单独隔离其中某一子因子的精确因果占比）。该发现为下一代设计提供了明确假设：将急切预注入改为「仅在首票投出 `insufficient` 时按需懒加载多跳切片与可达性证书」并开展独立单因素检验。

#### 表 3：正交组件消融归因与 Stage-1/1.5/2 漏斗遥测表（LaTeX 三线表）

```latex
\begin{table*}[t]
\centering
\caption{Orthogonal Component Ablation Attribution and Stage-1/1.5/2 Funnel Telemetry (RQ3-A \& RQ3-B).}
\label{tab:v50-ablation-funnel}
\small
\begin{tabular}{llccccccccccc}
\toprule
\textbf{Cohort} & \textbf{Arm} & \textbf{Elig.} & \textbf{Adj.} & \textbf{Conf.} & \textbf{Ref.} & \textbf{NR} & \textbf{Resc.} & \textbf{Cert.} & \textbf{TP/Tot (Prec.)} & \textbf{Dist. RC} & \textbf{Reqs} & \textbf{RMB} \\
\midrule
P3 16 C+B & v5.0 Full (Ours) & 224 & 224 & 97 & 116 & 11 & 20 & 148 & 41/97 (42.3\%) & \textbf{26} & 552 & 6.2644 \\
P3 16 C+B & v5.0 w/o Pillar C & 228 & 228 & 49 & 166 & 13 & 24 & 142 & 28/49 (57.1\%) & \textbf{19} & 421 & 5.3489 \\
P3 16 C+B & v5.0 w/o Pillar B & 231 & 231 & 100 & 82 & 49 & 0 & 0 & 45/100 (45.0\%) & \textbf{29} & 562 & 5.1672 \\
P3 16 C+B & v4.2 Full (Worktree) & 274 & 274 & 41 & 215 & 18 & 38 & 171 & 24/41 (58.5\%) & \textbf{19} & 441 & 5.9327 \\
\midrule
P3 All 22 & v5.0 Full (Ours) & 372 & 360 & 197 & 148 & 27 & 26 & 260 & 100/197 (50.8\%) & \textbf{66} & 880 & 10.3573 \\
P3 All 22 & v5.0 w/o Pillar B & 372 & 366 & 197 & 110 & 65 & 0 & 0 & 107/197 (54.3\%) & \textbf{75} & 882 & 8.2255 \\
P3 All 22 & v4.2 Full (Worktree) & 409 & 409 & 96 & 288 & 25 & 55 & 259 & 62/96 (64.6\%) & \textbf{53} & 689 & 9.2499 \\
\midrule
Core-10 (4M) & v5.0 Full (Ours) & 473 & 460 & 259 & 188 & 21 & 18 & 337 & 113/259 (43.6\%) & \textbf{81} & 1181 & 41.7295 \\
Core-10 (4M) & v5.0 w/o Pillar B & 483 & 477 & 264 & 169 & 50 & 0 & 0 & 126/264 (47.7\%) & \textbf{92} & 1205 & 35.1824 \\
Core-10 (4M) & v4.2 Full (Worktree) & 614 & 614 & 204 & 394 & 16 & 32 & 409 & 104/204 (51.0\%) & \textbf{87} & 1068 & 46.6001 \\
\bottomrule
\multicolumn{13}{l}{\footnotesize NR = \texttt{stage2\_needs\_review}; Resc. = 1-hop symbol rescue calls; Cert. = reachability/scope certificates attached. Core-10 (4M) sums across 40 model-snapshot cells/arm.}
\end{tabular}
\end{table*}
```

## 4. 跨家族泛化与旗舰模型缩放效应（`Fresh-Holdout-v5` `Core-10`，`240` 格）

在预设的平衡核心集 `Core-10`（`C3_c_alpha/beta`、`C4_rust_alpha/beta`、`B5_alpha/beta`、`B6_alpha/beta`、`A7_mossos_ipc_shm`、`A10_sc7_ipc_signal`）上，我们将 Phase 3 `deepseek-v4.1-flash` 切片（`60` 格、`322` 条发现）与 Phase 4 新增三模型（`qwen3.8-flash`、`qwen3.8-max`、`deepseek-v4-pro`，`180` 格、`646` 条发现 = `322 TP / 324 FP`）合并为完整的 **`4 模型 × 6 主臂 = 240` 动态格**矩阵（共 `968` 条盲审发现、`52` 个跨模型唯一真实根因）。

### 4.1 四模型合并及分层缩放结论

1. **结构化系统架构优势在跨家族与旗舰缩放下持续呈现（RQ2）**：在四模型合并（每臂 `40` 格、`64` 模型-种子、`8` 模型-CVE 配对）下，`v50_full`（`ΣRC=81`、并集 `U=37`、种子 `25/64`、Track B 严格联合 `4/8`、`¥41.7295`）在全集根因与 Track C 种子两项指标上均统计显著超越三支外部 CLI：
   - 对比 `opencode_mcp_nav8`（`ΣRC=59`、种子 `16/64`）：全集根因 **`b=40, c=18, p=0.0054`**，种子 **`b=12, c=3, p=0.0352`**；
   - 对比 `opencode_native`（`ΣRC=45`、种子 `11/64`、`¥62.7677`）：全集根因 **`b=55, c=19, p<0.0001`**，种子 **`p=0.0066`**，Track A 根因 **`p=0.0351`**，且成本低 `33.5%`；
   - 对比 `claudecode_native`（`ΣRC=28`、完成仅 `13/40` 格）：ITT 下全集根因 **`p<0.0001`**（详见第 5 节百炼 Anthropic SSE 计费截尾混杂披露）。
2. **跨模型描述性异质性（RQ1）**：
   - 四模型合并中，`v50_full` 的 Rust 种子总数达 **`17/32`**（高于 `v42_full` 的 `14/32`），其中旗舰 `deepseek-v4-pro` 的 Rust 种子从 `1/8` 升至 **`4/8`**；
   - 但在整体根因维度，四模型合并下 `v50_full`（`ΣRC=81`, `43.6%`）与 `v42_full`（`ΣRC=87`, `51.0%`）未见统计显著差异（`b=18, c=24, p=0.4408`）。在描述层面上需同时关注两点因素：(a) **单分片 fail-closed 中断**——`C3_c_beta__qwen3.8-max__v50_full` 前 4 个主分片全部成功并在 Stage-1 捕获了 `3` 条与种子相关的候选（`C3-C1`、`C3-C3`、`C3-C5`），仅因第 5 个垂直链单元 `unit-01-vert-p1` 两次解析失败触发 `partial_shard_failure`（`adjudicated=0`）；对照臂 `v42_full` 与 `no_gapverify_reach` 在该格各确认了 `4` 个 C 种子，而 `v50_full` 若未中断的反事实确认数不可知。在剔除 `C3_c_beta` 的 `9` 个共同完成格敏感性对照中，`qwen3.8-max` 上 `v50_full`（`29/63 = 46.0%`, `22 DistRC`, `5/8` Rust 种子）与 `v42_full`（`30/68 = 44.1%`, `23 DistRC`, `5/8`）及 `no_gapverify_reach`（`30/64 = 46.9%`, `22 DistRC`, `5/8`）基本持平；(b) **Flash 与 Flagship 间的描述性分化**——在 `deepseek-v4.1-flash` 上 `v42_full` 的 Stage-2 通过率仅 `38/219`（`17.4%`），`v50_full` 升至 `92/185`（`49.7%`）并净增 `+5` 根因；而 `qwen3.8-max` 与 `deepseek-v4-pro` 在 `v42_full` 下的通过率已达 `74/133`（`55.6%`）和 `59/199`（`29.6%`），且旗舰双模型 Stage-1 候选池合计 `332`（`133+199`）vs `v50_full` `223`（`100+123`；四模型合并全集为 `614` vs `473`）。需明确说明，4 模型样本仅构成描述性异质性观察，尚未经模型规模×架构正式交互项显著性检验。
3. **轻量 vs 旗舰性价比断层**：Flash 双模型合并（`20` 格/臂）在内部臂上的单位根因成本为 `¥0.1216–¥0.1561/RC`（`deepseek-v4.1-flash` 单模型 `¥4.9437` 检出 `26` 根因），而旗舰双模型（`qwen3.8-max` + `deepseek-v4-pro`）单位根因成本升至 `¥0.6549–¥0.9019/RC`（高出约 `5.4×–5.9×`）；在关闭思考模式（`disable_thinking=True`）下，`qwen3.8-max` 取得了最高单模型旗舰表现（`27 DistRC` @ `v42_full`、`26` @ `no_gapverify_reach`、`22` @ `v50_full` 9 格），而 `deepseek-v4-pro` 反而低于 `deepseek-v4.1-flash`。

#### 表 4：`Fresh-Holdout-v5` `Core-10` 跨模型与旗舰缩放全矩阵（`240` 动态格，LaTeX 三线表）

```latex
\begin{table*}[t]
\centering
\caption{Cross-Model and Flagship Scaling Matrix on Balanced \texttt{Core-10} of \texttt{Fresh-Holdout-v5} (4 Models $\times$ 6 Primary Arms = 240 Dynamic Cells, Intention-to-Treat).}
\label{tab:v50-cross-model-core10}
\small
\begin{tabular}{llcccccccc}
\toprule
\textbf{Model / Tier} & \textbf{Arm} & \textbf{Comp.} & \textbf{TP/Tot (Prec.)} & \textbf{Dist. RC} & \textbf{Seeds (C/R)} & \textbf{B-Joint} & \textbf{A-RC} & \textbf{Reqs} & \textbf{RMB} \\
\midrule
DS-v4.1-Flash & v5.0 Full (Ours) & 9/10 & 40/92 (43.5\%) & 26 & 9/16 (4/5) & 1/2 & 10 & 434 & 4.9437 \\
 & v4.2 Full (Worktree) & 10/10 & 25/38 (65.8\%) & 21 & 8/16 (3/5) & 1/2 & 9 & 344 & 4.5983 \\
 & v5.0 w/o Pillar B & 9/10 & 46/89 (51.7\%) & 30 & 11/16 (5/6) & 1/2 & 12 & 422 & 3.9005 \\
 & Claude Code 2.1 & 7/10 & 16/30 (53.3\%) & 13 & 2/16 (2/0) & 0/2 & 8 & 119 & 28.4278 \\
 & OpenCode + Nav8 MCP & 7/10 & 22/40 (55.0\%) & 19 & 4/16 (0/4) & 1/2 & 10 & 154 & 3.0605 \\
 & OpenCode Native & 7/10 & 19/33 (57.6\%) & 18 & 0/16 (0/0) & 1/2 & 14 & 180 & 2.9284 \\
\midrule
Qwen3.8-Flash & v5.0 Full (Ours) & 10/10 & 19/35 (54.3\%) & 16 & 5/16 (2/3) & 1/2 & 9 & 183 & 1.6134 \\
 & v4.2 Full (Worktree) & 10/10 & 20/33 (60.6\%) & 19 & 5/16 (2/3) & 1/2 & 10 & 138 & 1.2796 \\
 & v5.0 w/o Pillar B & 9/10 & 18/31 (58.1\%) & 17 & 6/16 (3/3) & 0/2 & 8 & 189 & 1.8129 \\
 & Claude Code 2.1 & 1/10 & 3/3 (100.0\%) & 3 & 3/16 (3/0) & 0/2 & 0 & 302 & 45.9770 \\
 & OpenCode + Nav8 MCP & 5/10 & 11/18 (61.1\%) & 11 & 3/16 (3/0) & 0/2 & 6 & 353 & 3.9791 \\
 & OpenCode Native & 3/10 & 3/5 (60.0\%) & 3 & 3/16 (3/0) & 0/2 & 0 & 426 & 4.4577 \\
\midrule
Qwen3.8-Max & v5.0 Full (Ours)$^*$ & 9/10 & 29/63 (46.0\%) & 22 & 5/16 (0/5) & 1/2 & 12 & 243 & 16.4508 \\
 & v4.2 Full (Worktree) & 10/10 & 34/74 (45.9\%) & 27 & 9/16 (4/5) & 1/2 & 12 & 257 & 19.0157 \\
 & v5.0 w/o Pillar B & 10/10 & 34/70 (48.6\%) & 26 & 9/16 (4/5) & 1/2 & 11 & 288 & 14.8093 \\
 & Claude Code 2.1 & 5/10 & 16/18 (88.9\%) & 12 & 2/16 (0/2) & 1/2 & 7 & 103 & 120.8741 \\
 & OpenCode + Nav8 MCP & 8/10 & 16/21 (76.2\%) & 14 & 4/16 (0/4) & 1/2 & 6 & 184 & 13.1357 \\
 & OpenCode Native & 7/10 & 7/10 (70.0\%) & 7 & 2/16 (2/0) & 0/2 & 3 & 197 & 15.1106 \\
\midrule
DS-v4-Pro & v5.0 Full (Ours) & 10/10 & 25/69 (36.2\%) & 17 & 6/16 (2/4) & 1/2 & 7 & 321 & 18.7217 \\
 & v4.2 Full (Worktree) & 10/10 & 25/59 (42.4\%) & 20 & 5/16 (4/1) & 1/2 & 9 & 329 & 21.7065 \\
 & v5.0 w/o Pillar B & 10/10 & 28/74 (37.8\%) & 19 & 5/16 (2/3) & 1/2 & 9 & 306 & 14.6597 \\
 & Claude Code 2.1 & 0/10 & 0/0 (--) & 0 & 0/16 (0/0) & 0/2 & 0 & 99 & 137.3327 \\
 & OpenCode + Nav8 MCP & 10/10 & 16/35 (45.7\%) & 15 & 5/16 (2/3) & 1/2 & 6 & 178 & 15.0518 \\
 & OpenCode Native & 7/10 & 18/28 (64.3\%) & 17 & 6/16 (3/3) & 0/2 & 8 & 333 & 40.2710 \\
\midrule
\textbf{Pooled 4M} & \textbf{v5.0 Full (Ours)} & 38/40 & 113/259 (43.6\%) & \textbf{81} (U=37) & 25/64 (8/17) & 4/8 & 38 & 1181 & 41.7295 \\
 & \textbf{v4.2 Full (Worktree)} & 40/40 & 104/204 (51.0\%) & \textbf{87} (U=38) & 27/64 (13/14) & 4/8 & 40 & 1068 & 46.6001 \\
 & \textbf{v5.0 w/o Pillar B} & 38/40 & 126/264 (47.7\%) & \textbf{92} (U=36) & 31/64 (14/17) & 3/8 & 40 & 1205 & 35.1824 \\
 & \textbf{Claude Code 2.1} & 13/40 & 35/51 (68.6\%) & \textbf{28} (U=21) & 7/64 (5/2) & 1/8 & 15 & 623 & 332.6116 \\
 & \textbf{OpenCode + Nav8 MCP} & 30/40 & 65/114 (57.0\%) & \textbf{59} (U=29) & 16/64 (5/11) & 3/8 & 28 & 869 & 35.2272 \\
 & \textbf{OpenCode Native} & 24/40 & 47/76 (61.8\%) & \textbf{45} (U=28) & 11/64 (8/3) & 1/8 & 25 & 1136 & 62.7677 \\
\bottomrule
\multicolumn{10}{l}{\footnotesize $^*$Excluding the single \texttt{C3\_c\_beta} \texttt{partial\_shard\_failure}, Qwen3.8-Max 9-cell sensitivity yields 22 Dist. RC (\texttt{v50\_full}) vs. 23 (\texttt{v42\_full}) and 22 (\texttt{w/o Pillar B}). Pooled 4M McNemar vs. \texttt{v50\_full} on all RCs: \texttt{v42\_full} $p=0.4408$, \texttt{w/o Pillar B} $p=0.0801$, \texttt{OpenCode+Nav8} $p=0.0054$, \texttt{OpenCode Native} $p<0.0001$, \texttt{Claude Code} $p<0.0001$.}
\end{tabular}
\end{table*}
```

## 5. 资源效率、全量状态截尾普查与协议层 SSE 计费敏感性分析

跨 Phase 3（`148` 格）、Phase 4 `Core-10`（`180` 格）与 Phase 4 `Dev-20` 纵向（`20` 格）合计 **`348` 个确认与缩放动态格**，全量互斥状态分布为：`completed = 285`、`capped_rmb = 27`、`parse_failed = 21`、`capped_requests = 11`、`partial_shard_failure = 2`、`timeout = 2`（`provider_billing_error = 0`、`cli_error = 0`，合计精确等于 `348` 格）。

### 5.1 协议层未结算负债披露与完成条件描述性敏感性分析（ITT vs Completion-Conditioned）

- **代理日志事实核验**：在 `claudecode_native` 跨 Phase 3 与 Phase 4 的全部 **`740/740`（`100.0%`）** 次转发请求中（其中 **`734` 次 HTTP 200 未解析出权威流式 `usage` 字段，另有 `6` 次上游 HTTP 502 错误**；原始日志仅证实全部 740 次均保留了未结算负债，不作单一上游原因归因），冻结的 `BailianRmbMeteringProxy` 按 `U7` 安全不变量 100% 保留了最坏上界预扣（`ceil(1.15 * req_bytes)` 非缓存输入 + `6144` 输出）。在 `202` 次旗舰模型 `claudecode_native` 请求中，单次预扣区间为 **`¥0.355644–¥3.959496`**；在 `Core-10` 上共有 **`26/40` 格**（含 `deepseek-v4-pro` 全部 `10/10` 格与 `qwen3.8-flash` `9/10` 格）在转发 **`5–40` 次请求**后即触发 `capped_rmb` 终止，单臂在 Phase 3+4 合计记账 **`¥355.4455`**（其中 Phase 4 占 `¥304.1838`）。因此，在保持全部单格确认信封（`64` 请求 / `¥5.00` / `¥15.00` / `540s`）**100% 锁定不变**的前提下，经用户明确授权解除 Phase 4 外层总账熔断以跑完整个实验矩阵。
- **完成条件（Completion-Conditioned）描述性敏感性**：仅在各自 `status == completed` 的子集上统计，四模型 `Core-10` 上各臂的**单完成格根因产出**与**微精确率**为：`v50_ablation_no_gapverify_reach` **`2.26` RC/格**（`47.2%`，`38/40` 完成）、`v42_full` **`2.18` RC/格**（`51.0%`，`40/40` 完成）、`claudecode_native` **`2.15` RC/格**（**`68.6%`**，`13/40` 完成）、`v50_full` **`2.00` RC/格**（`43.2%`，`38/40` 完成）、`opencode_mcp_nav8` **`1.97` RC/格**（`57.0%`，`30/40` 完成）、`opencode_native` **`1.88` RC/格**（`61.8%`，`24/40` 完成）。需严格声明：完成条件统计比较的是**各臂不同的自选完成快照子集**（例如 `claudecode_native` 仅完成 `13/40` 格），不能替代配对公平对照，也无法独立剥离计费截尾在总差距中的精确因果占比；而 OpenCode 两臂的未完成格（`10/40` 与 `16/40`）全部源于自身 `capped_requests`（`2` + `5` 格）、`parse_failed`（`8` + `9` 格）或 `timeout`（`0` + `2` 格），在 `Core-10` 仅 `2/2005` 次请求未结算。

#### 表 5：全量 348 动态格状态截尾普查、四模型 Core-10 单位产出效率与完成条件敏感性（LaTeX 三线表）

```latex
\begin{table*}[t]
\centering
\caption{Equal-Budget Efficiency, Cell-Status Censoring Census (All 348 Phase 3/4 Dynamic Cells), and Completion-Conditioned Sensitivity (4-Model \texttt{Core-10}).}
\label{tab:v50-efficiency-censoring}
\small
\begin{tabular}{lcccccccccc}
\toprule
\textbf{Arm} & \textbf{348-Cell Comp.} & \textbf{CapReq} & \textbf{CapRMB} & \textbf{Parse/Shd/TO} & \textbf{Unres. SSE} & \textbf{Core-10 \yen/RC} & \textbf{Req/RC} & \textbf{s/RC} & \textbf{CC Prec.} & \textbf{CC RC/Cell} \\
\midrule
v5.0 Full (Ours) & 68/72 & 3 & 0 & 1 & 0/2311 & 0.5152 & 14.58 & 46.7 & 43.2\% & 2.00 \\
v4.2 Full (Worktree) & 52/52 & 0 & 0 & 0 & 0/1413 & 0.5356 & 12.28 & 48.9 & 51.0\% & 2.18 \\
v5.0 w/o Pillar B & 50/52 & 1 & 0 & 1 & 6/1665 & 0.3824 & 13.10 & 40.2 & 47.2\% & 2.26 \\
v5.0 w/o Pillar C & 16/16 & 0 & 0 & 0 & 0/421 & 0.2815$^*$ & 22.16$^*$ & 55.3$^*$ & 57.1\%$^*$ & 1.19$^*$ \\
Claude Code 2.1 & 24/52 & 0 & 27 & 1 & 740/740 & 11.8790 & 22.25 & 83.9 & 68.6\% & 2.15 \\
OpenCode + Nav8 MCP & 41/52 & 2 & 0 & 9 & 2/1068 & 0.5971 & 14.73 & 77.5 & 57.0\% & 1.97 \\
OpenCode Native & 34/52 & 5 & 0 & 13 & 1/1453 & 1.3948 & 25.24 & 139.7 & 61.8\% & 1.88 \\
\bottomrule
\multicolumn{11}{l}{\footnotesize CC = Completion-Conditioned (\texttt{status == completed}; non-matched selected subsets). Parse/Shd/TO = \texttt{parse\_failed} + \texttt{partial\_shard\_failure} + \texttt{timeout} (2 timeouts on \texttt{opencode\_native}; 2 internal shard failures: \texttt{C3\_c\_beta/Qwen3.8-Max/v50\_full} and transient DNS \texttt{Errno -3} on \texttt{B5\_alpha/Qwen3.8-Flash/w/o Pillar B}). $^*$Phase 3 16-snap subset only.}
\end{tabular}
\end{table*}
```

## 6. `Tier-1: Dev-20` 历史纵向演进闭合（`original_frozen` vs `new_execution` 严格隔离）

本节结果**严格限定为开发驱动工程的纵向追踪证据**，绝不与第 2–4 节的未见前瞻确认集 `Fresh-Holdout-v5` 混同。历史基线 `v42_full` 来自只读归档 `phase8_paper_benchmark_20261210`（标记 `original_frozen`；封存的 `v4.2` 驱动将内部请求上限初始化为 `>=140` 并动态递增，实测单格最高消耗 `54` 次请求于 `C1_c_beta`，而外部 CLI 历史上限为 `32` 请求），新代 `v50_full` 为 Phase 4 在冻结 Commit `13884b61` 上重新执行的 `20` 个独立格（标记 `new_execution`，统一 `64` 请求上限，经 Codex 6.3 盲审签收并与历史 Phase 8 全部 `21/21` 共享根因家族标签 100% 一致）。

| 评估维度（`deepseek-v4.1-flash`） | `v42_full`（`original_frozen`，Phase 8 历史） | `v50_full`（`new_execution`，Phase 4 冻结） | 纵向净变化 / 精确 McNemar |
|---|---:|---:|---|
| 完成状态 / 请求数 / 成本 / 耗时 | `20/20` / `513` / `¥6.0765` / `1211.7s` | `19/20`（`1 capped_requests`） / `684` / `¥7.4346` / `1139.8s` | 单位根因成本持平（`¥0.1841 → ¥0.1859/RC`） |
| 全集 TP / 总报（微精确率） | `40/57`（70.2%） | `49/105`（46.7%） | `+9 TP`，微精确率 `-23.5pp` |
| **全集独立根因数** | **`33`** | **`40`** | **`+7`（`+21.2%`），`b=15, c=8, p=0.2100`** |
| Track C 严格种子（C / R；根因级 `/15` 有效） | `6/16`（`5/1`；RC `7/15`） | `7/16`（`4/3`；RC `8/15`） | Rust 严格种子 `1/8 → 3/8`（新增 `SEED-R02, R05`，失 `SEED-C01`，`p=1.0000`） |
| Track B 目标（`/8` 目标、`/5` 配对）/ 幽灵 / 严格联合 | `2/8`（`2/5`）/ `0` / `2/5` | `3/8`（`3/5`）/ `1` / `3/5` | 新增命中 `B3`（`threadx_modmgr_created_obj_check_spoof`）；`B1_alpha` 出现 1 幽灵（`bf-0084`） |
| Track A 独立根因（`A1..A6`） | `21` | `24` | `+3` 净增（`A3: 1→3`, `A6: 2→4`），`b=10, c=7, p=0.6291` |
| 分层核验：5 校准快照 vs 15 未校准快照 | 5 校准 `11` RC（`13/20`）<br>15 未校准 `22` RC（`27/37`） | 5 校准 `14` RC（`18/29`）<br>15 未校准 `26` RC（`31/76`） | 15 个未校准快照同样贡献 `+4` 净增根因（非局限于 5 校准格） |

#### 表 6：`Tier-1: Dev-20` 纵向演进对比表（严格分列 `original_frozen` 与 `new_execution`，LaTeX 三线表）

```latex
\begin{table*}[t]
\centering
\caption{Development-Informed Longitudinal Tracking on \texttt{Tier-1: Dev-20} (\texttt{deepseek-v4.1-flash}). Historical \texttt{original\_frozen} results are strictly separated from \texttt{new\_execution} and never pooled with \texttt{Fresh-Holdout-v5}.}
\label{tab:v50-dev20-longitudinal}
\small
\begin{tabular}{llccccccccc}
\toprule
\textbf{Arm} & \textbf{Provenance} & \textbf{Comp.} & \textbf{TP/Tot (Prec.)} & \textbf{Dist. RC} & \textbf{C-Seeds (Strict/RC)} & \textbf{B-Joint} & \textbf{A-RC} & \textbf{5-Cal / 15-NonCal RC} & \textbf{Reqs} & \textbf{RMB} \\
\midrule
v4.2 Full & \texttt{original\_frozen} & 20/20 & 40/57 (70.2\%) & 33 & 6/16 (7/15) & 2/5 (g=0) & 21 & 11 / 22 & 513 & 6.0765 \\
v5.0 Full & \texttt{new\_execution} & 19/20 & 49/105 (46.7\%) & \textbf{40} & 7/16 (8/15) & 3/5 (g=1) & \textbf{24} & 14 / 26 & 684 & 7.4346 \\
\midrule
GCC 16 (C, Hist.) & \texttt{original\_frozen} & 11/15$^*$ & 1/5 (20.0\%) & 1 & 1/8 C (SEED-C08) & 0/5 & 0 & -- & 0 & 0.0000 \\
\bottomrule
\multicolumn{11}{l}{\footnotesize \texttt{v42\_full} vs. \texttt{v50\_full} paired exact McNemar on all Dev-20 RCs: $b=15, c=8, p=0.2100$. $^*$11/15 GCC-applicable C cells completed (overall historical static completion is 11/20 including 5 \texttt{compile\_unavailable} Clippy Rust cells). Historical Dev-20 external CLIs used a 32-request cap and are archived read-only without re-execution.}
\end{tabular}
\end{table*}
```

## 7. 效度威胁与局限性（Threats to Validity）

### 7.1 内部效度威胁（Internal Validity）
- **Stage-2 序贯投票相关性与名义阈值启发式属性**：同一切片下多次 LLM 采样投票并非严格独立同分布，因此 `aggregate_msprt_votes` 中的名义对数似然比阈值仅作为经验性启发早停规则，而非精确频率学 I/II 类错误率保证。
- **百炼 Anthropic SSE 协议未结算负债混杂**：`claudecode_native` 全部 `740/740` 次请求（Phase 3 22 格 `236` 次 + Phase 4 30 格 `504` 次；合并 4 模型 Core-10 40 格中占 `623/623` 次；包含 `734` 次无解析 `usage` 的 HTTP 200 与 `6` 次 HTTP 502）均保留了最坏上界负债，在旗舰与部分轻量格上提前触发 `capped_rmb`（`26/40` Core-10 格）。本报告已通过 **ITT 与完成条件描述性敏感性双口径并列汇报**予以披露，但无法等同于拥有原生精确 SSE 结算时的 `claudecode_native` 全预算表现。
- **严苛 fail-closed 分片策略放大偶发解析失败**：在 `Core-10` 240 格中出现 2 次内部 `partial_shard_failure`（`C3_c_beta__qwen3.8-max__v50_full` 单辅助视图解析失败、`B5_alpha__qwen3.8-flash__v50_ablation_no_gapverify_reach` 瞬时 DNS `Errno -3`）。我们按 ITT 原则保留原始第一次结果不重跑，同时提供 9 格共同完成敏感性对照。
- **历史 `Dev-20` 纵向对比的请求上限差异**：历史 `v42_full`（`original_frozen`）在封存的 `v4.2` 驱动下初始化内部请求上限 `>=140` 并动态递增（单格实测最高 `54` 次请求），而 `v50_full`（`new_execution`）采用统一 `64` 请求上限；因此严谨的同预算 `RQ1` 对照以 `Fresh-Holdout-v5` 上严格并列运行的 `v42_full`（`64` 请求）vs `v50_full`（`64` 请求）为准。
- **Stage-2 内部输出上限**：所有动态臂外层代理统一施加 `max_output_tokens_cap = 6144`，内部 Stage-2 结构化 JSON 裁决调用额外约束 `max_completion_tokens = 2048`（已公开记录）。

### 7.2 构念效度威胁（Construct Validity）
- **开放世界 Track A 与合并根因 McNemar 检验的经验并集与簇内相关性**：对于自然缺陷 Track A，未知全仓真缺陷总数，精确 McNemar 检验以全部实验臂共同检出并经双盲确认的真缺陷并集作为检验全集；此外，同一内核快照内并存的多个根因可能共享上下文难度而存在簇内相关性，因此我们同步提供固定分母的 Track C 种子（`N=16` / `N=64`）与 Track B 历史 CVE（`N=6`）检验作为锚定。
- **严格种子匹配口径与静态分析器可用性边界**：Track C 严格区分完整双子句种子命中与部分根因命中（如 `Dev-20` `bf-0070` 获 TP 但不计入严格种子）；静态基线中 `Cargo Clippy` 因宿主机缺失组件处于 `compile_unavailable`（`5/5` Rust 格）、`PurCL/RepoAudit` 因 Python 3.14 与旧版 `tree-sitter<0.22` 不兼容而无法运行，二者均单独汇报可用性，绝不计为 0 误报。

### 7.3 外部效度威胁（External Validity）
- **共享上游代码库边界**：尽管 `Fresh-Holdout-v5` 在代码冻结 `+3986.577s` 后独立构建并与 `Dev-20` 保持 `0` 路径重叠与 `0` 内容 SHA-256 重叠，两层基准在 6 个冻结代码库中仍共享 **`5` 个上游内核代码库**（`mossos`、`sc7`、`freertos`、`contiki_ng`、`threadx`；`chibios` 未入选 `Fresh-Holdout-v5`），故将其精确定位为「目标不相交的前瞻冻结确认评估」，向完全陌生大型内核（如 Linux/seL4 主线）的泛化仍需后续独立验证。
- **Track A 唯一文件名资格约束与非思考推理模式**：MOSS 候选选取受冻结驱动 `auto_prune_duplicate_basenames=True` 约束排除了同名候选 `kernel/src/syscall/fs/io.rs`（已在 Phase 3 前公开记录）；全实验统一设定 `disable_thinking=True`（并排除 `glm-5.3`），长思维链（thinking-enabled）推理模式下的旗舰缩放曲线留待未来工作。

## 8. 全流程精确人民币账本与可复现资产索引

| 阶段 / 账本项 | 格数 | 6 位精确花费（RMB） | 4 位汇报花费（RMB） | 备注 |
|---|---:|---:|---:|---|
| Phase 0（`phase0` 双协议预检） | `0` | `0.001038` | `¥0.0010` | 5 模型 OpenAI + Anthropic 连通性核验 |
| Phase 1（`dev_calibration` 开发校准） | `5`（+3 预修） | `2.968951` | `¥2.9690` | 终版 5 格 `1.902363` + 3 预修 `1.066588` |
| Phase 2（`static_baselines` 静态基线） | `22` 静态 | `0.000000` | `¥0.0000` | `GCC 16 -fanalyzer` 17 C + `Clippy` 5 Rust |
| Phase 3（`phase3_confirmatory` 主力 22 快照） | `148` | `99.008396` | `¥99.0084` | `deepseek-v4.1-flash` × 7 动态臂 |
| Phase 4A（`phase4_dev20_longitudinal` 纵向） | `20` | `7.434572` | `¥7.4346` | `v50_full × deepseek-v4.1-flash` on `Dev-20` |
| Phase 4B — `qwen3.8-flash`（Core-10） | `60` | `59.119771` | `¥59.1198` | 含 `claudecode_native` 未结算预扣 `¥45.9770` |
| Phase 4B — `qwen3.8-max`（Core-10） | `60` | `199.396068` | `¥199.3961` | 含 `claudecode_native` 未结算预扣 `¥120.8741` |
| Phase 4B — `deepseek-v4-pro`（Core-10） | `60` | `247.743343` | `¥247.7433` | 含 `claudecode_native` 未结算预扣 `¥137.3327` |
| Phase 5（终审、总表合成与回归） | `0` | `0.000000` | `¥0.0000` | 零新增模型 API 调用 |
| **Phase 9 累计总计（`global_rmb_ledger.json`）** | **`353` 执行（`290` 完成）+ `22` 静态** | **`615.672139`** | **`¥615.6721`** | 阶段总额与格账本逐微元精确闭合（误差 `0.000000`） |
| *独立历史只读资产：Phase 8 `Tier-1: Dev-20`* | *`200` 动态 + `20` 静态* | *`179.515485`* | *`¥179.5155`* | *`original_frozen`，与 Phase 9 账本严格隔离* |

### 8.1 关键加密封存与可复现索引

- `v50_code_freeze_seal.json`: `787dcef829630b592273fa668a0a1355b69b22b500d7d001ee2811121df557ad`（Commit `13884b61246ca73c955884765e8cbb7cbed2f842`）
- `fresh_holdout_v5_master_seal.json`: `01d0d193b9a82838b6fe7d7ff4bbf35a7edb771b78b1734f03142644ba40dbb8`（`+3986.577s` 后封存）
- `phase3_confirmatory/blind_verdicts.json`: `9f8cb74944d0767de686858e28fb8c7b5d0373d984b9ca669ba4ea95decfa2c0`（`846` 条，Codex 6.3 签收 `58062385fd85b6a6...`）
- `phase4_core10/blind_verdicts.json`: `74aeb1e34885fdbfc31d1ce2c36e454dce5d1ee594b5591ba375afba6a6e9e07`（`646` 条，Codex 6.3 签收 `bec2fb9741e7cb12...`）
- `phase4_dev20_longitudinal/blind_verdicts.json`: `eee239530c1f75b02e36f0557c33293cd117d8c68830cb1edd0aeb00b27f0acd`（`105` 条，Codex 6.3 签收 `76ede30b6d7976ee...`）
