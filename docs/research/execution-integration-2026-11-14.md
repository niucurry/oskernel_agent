# 评测方执行证据接入与冻结版本复现

承接[首组执行开发实验](execution-validation-2026-11-14.md)。本轮完成了显式评测方记录的离线接入、分项补充展示，以及仓库内固定实验入口；没有新增模型调用。它不是通用内核执行器，没有自动生成可信评分，也不构成独立验证集上的方法有效性实验。

## 实现与信任边界

- `analysis/execution_evidence.py` 接收显式指定、位于被评仓库外的 manifest。核对原报告文件、清单文件、清单快照、237 个源码文件、目标断言的完整对象哈希，以及列出的原始执行产物。新增／删除源码文件、错配条件／版本、产物缺失或改变都会拒绝接入。
- 场景绑定独立的原始命令与 stdout/stderr、退出码、超时和耗时记录。根据 stdout 重新计算 JSON 观测，不采信旧 result.json 的“通过”字段。布尔值与数字严格区分，重复 JSON 字段、非有限数字输出、复用同一记录均不接受。
- 构建／环境准备失败、超时、异常退出、无效输出、观测不同均保留。只有预设观测匹配，且评测方预先声明其与断言的反例关系，才显示 `counterexample_observed`；不根据任意测试失败自动判定报告错误。
- `cli/execution_evidence.py` 不执行命令、不调用模型。它只向新目录写补充 JSON/HTML，不覆盖原报告。`render_tree_html(..., execution_evidence=...)` 支持评测端显式传入核对结果并再次检查报告内容哈希；模型报告中的同名字段不会被自动采用。
- manifest 本身是**可信评测方输入**。哈希提供绑定与修改检测，不提供运行者身份认证；也不能机械证明自然语言解释的充分性。`dataset_role` 是声明，不能由该导入器证明数据独立性。当前同一用户空间中的文件存储不是防篡改服务。

状态互不替代：原 `source_status`、原执行状态、原引文错误完整保留；新增执行状态为 `not_run`、`bounded_observations`、`execution_inconclusive` 或 `counterexample_observed`。已有反例和其他未完成场景可以同时存在。所有数值分数保持 `not_computed`。

## 历史记录接入

在 `/home/niu/agent-execution-integration-20261114/historical-bundle/` 保存旧开发运行的副本与新 manifest；导入脚本 `import_existing.py` 留在同级目录。旧产物原地不变。

- `historical-import-verified/execution-evidence.html`：八场景补充报告。
- `historical-import-verified/execution-evidence.json`：两类状态并列：核心项原状态 `insufficient`，新增有限行为观测；普通空指针结论原状态 `supported`，新增反例。
- 历史记录是事后接入，旧运行器没有在执行前固定版本；已在协议限制中明确列出。当前全仓库文件清单是在导入时采集，不能倒称它已经在旧执行前完整落盘。旧 spec 已固定的函数／头文件／测试程序哈希另外核对。

## 仓库内可复现实验

入口：[run.py](../../experiments/execution_validation_20261114/run.py)，配套固定 `protocol.json` 和 `harness.c`。它只处理这组已知的睡眠锁开发场景，拒绝其他清单／断言，不向模型暴露执行接口。

执行前保存源码全集、原报告、清单、断言对象、提取函数、测试程序、运行器及核验／解析／导出模块的哈希和副本；同时记录 Python／解析依赖版本、平台、GCC 和 bwrap 文件哈希、编译命令与资源上限。`started.json` 在编译前绑定 spec。不是完整容器镜像冻结：系统库和宿主内核仅记录环境，尚未逐文件固定。

继续使用已有 bwrap/GCC 13；独立命名空间、无宿主 home/config、空环境。编译仅写实验副本；执行时 `/work` 为只读。限制 CPU 10 秒、地址空间 512 MiB、单输出文件 1 MiB、描述符 64、core 0；构建墙钟 15 秒、场景 5 秒。输出写入受大小限制的文件，避免无限管道积累；超时结束进程组。异常和准备失败保留 result，不无限重试。

运行命令（`--output` 必须是不存在的新目录）：

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python \
  experiments/execution_validation_20261114/run.py \
  --repo /home/niu/agent-recall-probe-20261029/original/T202510486995194-334 \
  --report /home/niu/agent-recall-integration-20261101/acceptance-fa1a8acf/tree.json \
  --plan-snapshot /home/niu/agent-recall-integration-20261101/acceptance-fa1a8acf/resume-plan.snapshot.json \
  --output /home/niu/agent-execution-integration-20261114/NEW-RUN
```

最终本轮运行：[reproduction-02/result.json](/home/niu/agent-execution-integration-20261114/reproduction-02/result.json)、[冻结 spec](/home/niu/agent-execution-integration-20261114/reproduction-02/spec.json)、[补充报告](/home/niu/agent-execution-integration-20261114/reproduction-02/report/execution-evidence.html)。`reproduction-01` 保留，第二次增加异常结果完整性与依赖模块版本冻结，不是为了改变模型结果。

8/8 场景匹配预设观测；核心引文错误仍为 `missing_target_quotes`、`unverified_evidence`；普通空指针结论仍有短路边界反例。场景进程耗时合计约 0.074 秒，仅为本机一次观测，不是性能基准。237 个原仓库文件、原报告及清单前后一致。模型请求 0；已封存验收仍为 77 次、1,418,213 token。

**重复同一八场景不增加独立样本量。** 非持有者直接释放的观测符合预设并不表示该行为质量合格；所有场景仍使用桩函数，不是内核启动、多核或真实调度验证。

## 测试与未完成部分

记录根目录 `/home/niu/agent-execution-integration-20261114/`：

| 检查 | 结果与记录 |
| --- | --- |
| 新导入／绑定／展示测试 | 32 项，通过；包含完整 HTML 显式绑定及拒绝模型自报字段 |
| 原 412 项相关回归 + 上述 32 项 | 444 项通过，`regression-verified.xml` |
| 固定运行器和真实沙箱检查 | 5 项通过，`reproduction-final-tests.xml`：错报告、错源码清单、准备异常、拒绝覆盖、真实超时／只读／输出限制 |
| 第一次扩大回归 | 441 通过、2 项 PDF 字体环境失败，`regression-first.xml`；补带已有 FINALS_CJK_FONT/FINALS_CJK_BOLD_FONT 后解决，没有安装字体 |
| 新完整 HTML 测试初版 | 缺必填 question 字段而失败，`regression-final.xml`；补齐夹具后通过，没有放宽生产校验 |

本轮未重新运行 14 项 OpenCode 联调：没有修改模型调用或召回路径；上一轮通过记录继续作为其版本证据，不能改写为本轮全项目通过。全项目此前缺 torch/qdrant_client 的 5 个收集错误仍未解决。

真实内核环境只完成检查：PATH、`/opt`、`/usr/local` 和可见项目路径中未找到需要的 RISC-V/LoongArch GCC、QEMU 或指定磁盘镜像。遵守“不新增依赖”，没有安装／下载或把桩环境当成内核验证。

接下来仍需通用且评测方控制的执行协议、可信分项映射、独立仓库／金标准、同预算基线与消融，以及真实内核适用条件。[研究证据与下一步协议](research-evidence-matrix-2026-11-14.md)单独追踪，不把本轮工程验证当作整份计划完成。
