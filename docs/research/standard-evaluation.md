# 按标准评价功能与工程亮点（生产系统使用手册）

> **生产部署与科研边界说明**：**实际落地使用的内核评价系统（`oskernel-evaluate` / `python3 -m oskernel_agent.evaluation`）完全采用阿里云百炼平台国产大模型**（默认 `deepseek-v4.1-flash`，支持通义千问 `qwen3.8-flash`、`qwen3.8-max`、`qwen-plus`、`qwen-max` 及 `deepseek-v4-pro`、`deepseek-v3`、`deepseek-r1` 等，代码层强制拦截任何境外模型，零境外依赖）。仓库中 `evaluation.judging` 下的 GPT/Gemini 脚本**仅限论文科研阶段对冻结实验答卷做第三方事后核验**，绝不参与实际内核评价系统的部署、运行与计分。

默认使用 [2026 评判标准与逐项依据](kernel-standard-2026.md)。采用内核实现赛道评审说明的十个能力域，不评价诚信、借鉴、AI 使用、提交记录或答辩表现。技术方案用于确定架构、阶段、平台、参测环境和基准运行证据。

综合范围 `--profile kernel` 包含 62 个基础项、19 个兼容扩展、3 个工程机制候选，共 168 个源码子要求。另有 15 个外部运行与工程验收项。每一行列出赛规原件页码、行业参考和验收目标。现有八个子系统的检索表达式与 2026 补充项共同构成源码检查集。系统调用的原始 Linux ABI、POSIX.1-2024 可移植接口、处理器规范及 Linux 实现参考各自限定适用范围。具体源码检查和汇总公式属本研究设计。

旧版实验可用 `--profile kernel-v1` 复现。单独指定 `--profile filesystem`、`memory`、`process`、`scheduler`、`ipc`、`device`、`syscall`、`architecture` 或 `synchronization` 时只评相应的源码子集。旧版覆盖率和亮点数不能直接与新版比较。

## 本地离线与阿里云百炼运行

在 `agent/` 目录执行以下命令。不加 `--bailian` 时默认完全离线，不读取项目凭据，不执行被测内核。参见[v2 完整研究报告](kernel-evaluation-v2.md)。

2026 标准在语法解析器可用时**默认自动启用 `v2` 引擎（`--engine auto` → `v2`，含多分辨率仓库制图、离散句柄 Def-Use 偏移检查、存在性动作见证与 Selective-K3 自适应三读）**；历史 `v1` 实验可通过 `--engine coherent` 显式重放。项目现有 `requirements.txt` 已列出依赖（`tree-sitter==0.25.2 tree-sitter-c==0.24.1 tree-sitter-rust==0.24.2 PyYAML`）。

```bash
# 离线静态评价（默认启用 v2 引擎）
PYTHONPATH=src python3 -m oskernel_agent.evaluation \
  --profile kernel --repo ../benchmarks/kernels/sc7 --out data/output/evaluation/kernel-sc7
PYTHONPATH=src python3 -m oskernel_agent.evaluation \
  --profile kernel --repo ../benchmarks/kernels/mossos --out data/output/evaluation/kernel-mossos

# 运行全部 80 项标准评价单元测试
PYTHONPATH=src python3 -m unittest \
  tests/test_standard_evaluation.py tests/test_kernel_evaluation.py \
  tests/test_contest_standard.py tests/test_joint_evaluation.py \
  tests/test_v2_evaluation.py tests/test_kernel_judging.py -v
```

每个输出目录中，`report.html` 可离线查看并展开源码，`evaluation.json` 保留标准、索引、来源映射三个摘要及逐项证据。复用同一输出目录将覆盖这两个文件。报告含项目和依赖源码片段。每项的 `retrieval.certificate` 标出可用入口、候选规模、分支排除和截断，子项 `witness` 给出函数、深度及必要条件。模型复核后可在 `readings` 查看两次原始判定和引用。报告将需人工确认的线索放在 `method.review_queue`，与正式缺口分开，单独记录摘要。

## 分域结果与实测证据

每个能力域单独计算已实现基础项占适用基础项的比例，证据不足保留在分母。虚实一致性、长期稳定性与性能只展示外部证据，没有源码分母时显示横线。规则初评和可选的模型复核都不能替代运行验收。默认 `--stage final` 列出 QEMU 与真机，`--stage preliminary` 只要求 QEMU 并将两项虚实配对标成不适用。

`--observations` 可选，从评测方目录读取 JSON 清单，条目样例如下。先做一次离线评价取得 `source.tree_sha256` 和 `standard.sha256`。将占位符替换为对应的小写 SHA-256。附件应放在清单所在目录或其子目录。

```json
{
  "tree_sha256": "<源码索引摘要>",
  "standard_sha256": "<标准摘要>",
  "results": [
    {
      "id": "RT10",
      "target": "rv-qemu",
      "result": "pass",
      "summary": "说明运行环境、输入、预期、实际结果与判定理由",
      "artifact": "logs/rv-qemu.txt",
      "sha256": "<实测附件摘要>",
      "workload_sha256": "<同一套输入与参数的摘要>",
      "result_sha256": "<排除时间戳等非确定字段后的行为结果摘要>"
    }
  ]
}
```

- 平台为 `rv-qemu`、`la-qemu`、`rv-board`、`la-board`。RT15 使用 `common`，无需输入和结果摘要。结果填 `pass` 或 `fail`，同一编号和目标仅接受一份汇总。
- RT10、RT11 需同架构的两份记录。缺记录为待验证，输入摘要不同为不可比较，结果摘要不同则报告未通过。RT14 只有同平台的正确性、通用性和稳定性等前提记录齐全且通过时才可显示通过。
- 程序校验附件文件摘要、标准与索引绑定、平台匹配和部分逻辑关系。运行事实、设备身份、测试强度、结果规范化方式及记录内容仍需实测人员核实。未上传记录不会记作失败。程序不执行附件或构建被测仓库。

```bash
PYTHONPATH=src python3 -m oskernel_agent.evaluation --repo ../benchmarks/kernels/sc7 \
  --stage final --observations /path/to/observations.json --out data/output/evaluation/with-records
```

## 标准维护

[依据清单](../../src/oskernel_agent/evaluation/standards/2026/basis.json)记录十域、接口来源、行为目标、角色和运行项。[补充检索定义](../../src/oskernel_agent/evaluation/standards/2026/supplement.json)增加 ABI、页表、同步、事件、架构和可选优化检查。每条源码子要求沿用所在行的共同依据，JSON 报告的 `checks[].refs` 和 `items[].refs` 指向 `standard.sources`。运行记录通过编号关联 `standard.observations`。内置标准载入时检查缺项、错误引用、章节和角色。修改后在工程根目录运行以下命令重新生成逐项表。

```bash
PYTHONPATH=src python3 -m oskernel_agent.evaluation.catalog > docs/research/kernel-standard-2026.md
```

## 两种口径

| 场景 | 功能判定 | 亮点归属 |
|---|---|---|
| 仅在依赖目录存在实现，项目未接入 | 证据不足 | 不计 |
| 项目委托库完成操作，链路有实现证据 | 计入相应子要求 | 库的机制不计 |
| 基础功能使用第三方库，项目另有独立的进阶实现 | 两级功能分别判断 | 只评价项目额外实现 |
| 能力证据充分，但增量来源不明 | 可计入功能 | 待核 |
| 明确返回不支持 | 对应要求有反证 | 不计 |

普通依赖和 Cargo 本地补丁都纳入索引。归属复用已有的库目录和包名规则，另外识别常见依赖目录和内嵌的 lwext4 文件头。环境有 PyYAML 时可以使用 [libraries.yaml](../../config/libraries.yaml)，否则采用比较模块内置的库表。项目路径本身无法证明作者身份。对移入普通目录、改名或与项目代码混合的第三方代码，应补充来源映射。

评测方可以用 `--ownership /path/to/ownership.json` 指定相对目录或文件与归属的对应关系。最长前缀优先，已识别的库不能通过项目标记提升为亮点。下面是示例文件。

```json
{
  "kernel/imported_fs": "third_party",
  "modules/legacy.c": "unknown",
  "libs/local_adapter": "project"
}
```

## 标准与判定

自定义研究时可用 `--standard /path/to/standard.json` 加载旧版格式。此模式没有 2026 赛规映射和实测清单，不能据此声称通过新版标准。标准与来源文件均由评测方保存在被测仓库外。标准包含受信任的正则表达式。下面的最小标准演示如何把同一条已接入的处理路径拆为基础项和进阶项。

```json
{
  "id": "fs-example-1",
  "title": "文件操作示例",
  "scope": "已分派的写操作",
  "items": [
    {
      "id": "B1", "name": "发起写入", "entries": ["sys_write"],
      "checks": [["write", "将请求传递给写后端", "(?:file_write|vfs_write)\\s*\\("]]
    },
    {
      "id": "A1", "name": "写入后记录变更", "base": "B1", "entries": ["sys_write"],
      "checks": [["change", "写入有进展时记录变更", "if[^;]*>\\s*0[^;]*record_change\\("]]
    }
  ]
}
```

- 每项用 `entries` 指定可替代的函数入口，或用 `literal` 定位伪文件注册字符串。每条 `checks` 依次填写编号、要求、支持模式和可选的明确反证模式。函数模式会屏蔽字符串，节点模式保留字符串。
- 默认按系统调用分派、分派表或注册位置检索，支持按分派标号识别改名处理函数。内核内部项使用 `"anchor": "kernel"` 查找入口、调用方、注册表、Rust 启动回调及具体类型的 trait 实现。库入口最多反查三层上游调用以寻找项目接入点。`hints` 的词用于同层调用排序。先展开两跳、最多 32 个函数，子要求仍有疑点时扩展到四跳、最多 64 个函数。每次模型判定只选一组入口，避免合并互不相干的实现。匹配时优先选靠近其他子要求的证据。查找不到入口、只找到部分证据、正反证据冲突均保留不确定性。同一入口内仍可能存在互斥分支，复杂的函数指针、宏、构建配置和同名方法需要复核。
- 子要求全有支持证据时判为已实现，全部明确反证时判为未实现，有明确支持和反证时判为部分实现，其他情形为证据不足。可用重复的 `--exclude FS12` 声明不适用，关联进阶项同步排除。基础项分母包含证据不足项，不含不适用项。进阶项另表统计。
- 新版将普通 Linux 接口扩展记为兼容能力。亮点只比较与 `base` 关联的额外机制和经复核的开放发现。基础项、进阶项均已实现，且额外机制具有可归属的项目操作证据，才能列为候选。库代码、单纯转发和来源不确定都不能单独支撑亮点。静态规则能验证特定结构，无法证明正式赛题达标、运行时正确性、性能提升或原创性。

## 阿里云百炼国产大模型在线评价

显式使用 `--bailian` 后会读取评测工程 `config.toml` 中的 `[api]` 配置，仅向阿里云百炼平台可信 HTTPS 端点（`dashscope.aliyuncs.com` 或 `token-plan.cn-beijing.maas.aliyuncs.com`，拒绝任何重定向跳转）发送截取的源码证据片段。**生产系统仅允许调用百炼国产大模型**：默认模型为 `deepseek-v4.1-flash`（也可在 `config.toml` 的 `[api].model` 中配置），并支持通过 `--model` 切换 `qwen3.8-flash`、`qwen3.7-plus`、`qwen3.8-max`、`qwen4-max`、`qwen-plus`、`qwen-max`、`qwen-turbo`、`deepseek-v4-pro`、`deepseek-v3`、`deepseek-r1`。传入任何境外模型名将被会话层直接拒绝。

```bash
# 使用默认百炼 deepseek-v4.1-flash 在线评价（默认 v2 引擎）
PYTHONPATH=src python3 -m oskernel_agent.evaluation --profile kernel --jobs 4 \
  --repo ../benchmarks/kernels/sc7 --bailian --out data/output/eval-online/sc7

# 离线复放核验（无需凭证、不发起任何网络请求）
PYTHONPATH=src python3 -m oskernel_agent.evaluation --profile kernel \
  --repo ../benchmarks/kernels/sc7 --replay data/output/eval-online/sc7 \
  --out data/output/eval-replay/sc7
```

- 首次请求提供入口、函数范围、调用链和首尾双窗/调用点救援筛选的实现片段（`v2` 最多 148 行）。模型可从已接入的函数中点选最多三个补充目标（扩展至最多 210 行并重判）。所有引用都用宿主分配的 `L` 行号，模型不能自行指定文件、执行命令或访问仓库。
- `v2` 默认采用 Selective-K3 自适应选择性三读：前两遍独立盲读达成共识时直接早停，仅在 `1:1` 分歧时触发第 3 遍无历史偏见独立盲读打破平局，且所有正向与反向证据均须通过本地语法树存在性路径验证与离散句柄 Def-Use 污点门禁。
- 开放亮点需要复核方明确同意，漏答时可单独补问。宿主再检查基础项、代码来源、实际操作与证据重叠。库机制、来源不明的增量和测试配置不计亮点。常见同名方法不用于推定库归属。已归属的项目代码仍只是工程候选。
- 百炼模式的 `responses/` 保存请求与响应，`calls.jsonl` 追加记录真实请求，包含源码的目录应留在本地。相同请求摘要可续跑，`--replay` 完全离线且缺失回执即中止。请求列表、实际返回模型、输入输出用量、复用数和估算金额均见 `evaluation.json`。估算按原 v50 费率，Token Plan 的实际扣费以平台为准。改动提示词、证据窗口或模型会产生新请求。保留不同版本时使用独立输出目录。

## 验证和分级

`validation` 保留核验过的引用数、含库证据的已实现项、规则与模型有变化的编号和两次判断的一致数。逐段复查文件、行号、原文及来源。仅基础项的未实现或部分实现且有明确反证时生成 `gaps`。P1 对应整项未实现、明确不支持或固定输出，P2 对应其他局部功能差距。D1 表示直接桩或固定输出，D2 表示依赖局部条件或先行语句的逻辑，D3 表示跨调用或跨文件。即使反证是桩或固定输出，也要按所需路径升级难度。这个分组描述取证范围，实际发现难度仍需用标注和对照试验校准。

[历史 `kernel-v1`（66 项标准）早期验证说明](#附录历史-kernel-v166-项标准早期冒烟记录) 已合并至本文末尾附录。新版默认离线运行，可显式传 `--engine v2` 启用多分辨率仓库制图、Def-Use 句柄偏移检查、存在性见证与 Selective-K3 自适应三读（完整实验结果见 [kernel-evaluation-v2.md](kernel-evaluation-v2.md)）。

## 研究使用边界

内置标准包含针对常见 C/Rust 实现形式的模式。正式实验已通过 81 个可执行行为对照、独立锁定的 `xv6 + rCore` 外部参照集以及 3 轮清空缓存独立运行进行交叉检验（详见 [kernel-evaluation-v2.md](kernel-evaluation-v2.md)）。静态源码证据仍不能替代双架构 QEMU 与真机开发板上的运行态验收。

## 附录：历史 `kernel-v1`（66 项标准）早期冒烟记录

2026 年 12 月 18 日在旧版 66 项标准（`--profile kernel-v1`，SHA-256 `5f500b97cd7ebd81925600f2a2776b5a758038d946f9ce83a3965b0dd5c52661`）上使用百炼 `deepseek-v4.1-flash` 完成了早期流程冒烟验证：[五个最小 C 样例](../../experiments/standard_evaluation/controls.py)（项目自研、已接入依赖库、未接入孤立库、直接返回 `-ENOSYS`、变量改名）静态初评符合 4/5、百炼语义复核符合 5/5（16 次请求）；SC7 与 MossOS 原型回执由 [`experiments/standard_evaluation/verify.py`](../../experiments/standard_evaluation/verify.py) 完成离线对账（共 296 次物理请求）。该早期版本已被 2026 十域综合标准（84 项源码 + 15 项运行验收）及 [v2 完整实证实验](kernel-evaluation-v2.md) 正式取代，旧版覆盖率不与新版直接比较。
