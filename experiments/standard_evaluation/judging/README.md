# 内核双评审复现

[研究报告](../../../docs/research/kernel-panel.md) · [冻结汇总](results.json) · [原对照程序的生成步骤](../study/README.md)

以下命令在 agent 目录运行。使用 Python 3.11 以上、requirements.txt 中固定的三个 Tree-sitter 依赖和 PyYAML。快照脚本使用 tarfile 的 data 解包过滤器，建议 Python 3.12 以上。本工作区有现成的 data/output/kernel_study/.venv，其他环境可将 py 改为已安装依赖的解释器。

## 离线校验本轮记录

```bash
export PYTHONPATH=src
py=data/output/kernel_study/.venv/bin/python
exp=experiments/standard_evaluation/judging
root=data/output/kernel_judge
judge=oskernel_agent.evaluation.judging
"$py" "$exp/analysis.py"
cmp "$root/rechecked.json" "$exp/results.json"
```

脚本校验五组冻结计划、请求和回答的摘要、调用台账、早期失败与补跑、双评审结果、逐条 HTML 和原始对照观测。旧版结果存在时还核验其计划和回执与新版相同。它生成 index.html 和 rechecked.json。原始源码、含代码的评审记录、二进制和 HTML 留在工作区的 data/output，干净检出可查 results.json 中的脱敏汇总。没有本地记录时，离线命令会明确报缺失，不会请求模型。

可用下列命令从已保存的两份回答重新生成某一报告。指定 repo 会重新索引源码，核对逐行摘要、文本、文件与调用归属。Kairix 索引时需要数 GB 内存。

```bash
"$py" -m "$judge" replay --out "$root/kairix" \
  --repo "$root/snapshot/kairix" --ownership "$root/snapshot/ownership.json"
"$py" -m "$judge" replay --out "$root/focus"
"$py" -m "$judge" replay --out "$root/programs"
```

## 对新仓库独立运行

```bash
export PYTHONPATH=src
py=python3
judge=oskernel_agent.evaluation.judging
repo=../benchmarks/kernels/sc7
work=data/output/new-panel
"$py" -m oskernel_agent.evaluation --engine coherent --repo "$repo" --out "$work/discovery"
"$py" -m "$judge" prepare --repo "$repo" --report "$work/discovery/evaluation.json" \
  --scope all --out "$work/panel"
```

若用了外部归属映射，初筛与 prepare 都传同一份 `--ownership`。all 覆盖全部适用条目。findings 只审核反证、机制候选、复核队列及相关基础项，changes 额外纳入初筛中模型与静态判定不同的条目。可选 `--extra` 启用面向 Rust 的补充检索。抽到的孤立行只作线索，不能证明实现。上游报告须使用当前综合标准且算法为 joint-witness-2。证据包存放在目标仓库和原评判输出目录之外，内容变化时需另建目录。

下列命令会把标准、相对路径和选取的代码片段发送到两个模型服务。运行前需有源码发送权限、本地可用的 codex 与 agy 命令和对应的模型访问权限。[Antigravity 无界面调用](https://antigravity.google/docs/cli/headless/)使用流式 JSON。本轮 agy 放在 data/output/kernel_judge/tools/agy，可通过 `--agy 路径` 指定。CLI 和模型版本写入汇总。没有修改全局配置。敏感字段过滤只能降低误发风险，不能替代对被测代码范围的控制。

```bash
"$py" -m "$judge" run --out "$work/panel" --online
"$py" -m "$judge" replay --out "$work/panel"
```

run 默认也只读本地记录。加 `--online` 只提交未命中缓存的批次。两位评审默认并行，每位内部顺序处理，`--workers` 可设 1 至 4。可用 `--judge codex` 或 `--judge antigravity` 单独取回一方，最后使用 replay 汇总。plan.json 为冻结证据，responses 按请求摘要保存原始最终回答，calls.jsonl 记录成功批次，failures.jsonl 记录提前中断。结果和可展开的源码引用在 result.json 与 report.html。不要把失败记录、缺证或模型意见不同转换成缺失功能。

## 重建本轮的证据包

使用新目录避免覆盖旧记录。先按[原实验指南](../study/README.md)生成 stateful、controls 的可执行观测。SC7 与 MossOS 的 changes 范围依赖原实验 delivery/replay 的综合报告。只做 Kairix 时可省去这两仓与对照的步骤。

```bash
export PYTHONPATH=src
py=python3
judge=oskernel_agent.evaluation.judging
exp=experiments/standard_evaluation/judging
root=data/output/new-kairix-panel
"$py" "$exp/kairix.py" --root "$root" --fetch
"$py" -m oskernel_agent.evaluation --engine coherent --repo "$root/snapshot/kairix" \
  --ownership "$root/snapshot/ownership.json" --out "$root/discovery/kairix"
"$py" -m "$judge" prepare --out "$root/kairix" --scope all --extra \
  --repo "$root/snapshot/kairix" --ownership "$root/snapshot/ownership.json" \
  --report "$root/discovery/kairix/evaluation.json"
"$py" "$exp/focus.py" --root "$root"
for name in sc7 mossos; do
  "$py" -m "$judge" prepare --scope changes --repo "../benchmarks/kernels/$name" \
    --report "data/output/kernel_study/delivery/replay/$name/evaluation.json" --out "$root/$name"
done
"$py" "$exp/programs.py" --out "$root/programs"
```

kairix.py 固定提交并导出内核相关目录，不执行仓库脚本。focus.py 使用同一源码验证专用检索路径和回调类型，固定九项，未读任何模型回答。programs.py 校验自建源程序、索引及原实验摘要，将预期值和观测值放在评审请求之外。重建不含旧回答，逐组显式运行 run --online 才会产生新的模型记录。重新询问的结果有随机性，不能用来替代本轮原始回答。
