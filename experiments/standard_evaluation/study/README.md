# 2026 功能评价实验复现

[实验设计](protocol.md) · [方法、实测结果与限制](../../../docs/research/kernel-evaluation-study.md) · [本轮汇总](results.json) · [外部参考集](external.json)

在 agent 目录运行。只需 Python 3.11 以上、requirements.txt 中的三项 Tree-sitter 依赖和 PyYAML。编译自建对照还需要 cc、Rust 2021 编译器。记录的编译器和解释器版本见汇总及本地报告。所有路径都相对 agent 目录。完整数据含源码片段，放在 git 忽略的 data/output/kernel_study 目录。复现实验时使用工作副本保留原始回执。

## 离线核验本轮数据

本工作区保留了精简环境。干净检出没有原始支付记录、源码片段或模型响应，可直接查看 results.json 或从下一节重建静态对照。只有拥有对应的本地原始记录才能逐请求复放。运行下列脚本不需要凭证。

```bash
export PYTHONPATH=src
study=experiments/standard_evaluation/study
out=data/output/kernel_study
python_eval="$out/.venv/bin/python"
"$python_eval" "$study/analysis.py" --out "$out/rechecked.json"
cmp "$study/results.json" "$out/rechecked.json"
"$python_eval" "$study/read_controls.py"
"$python_eval" "$study/read_controls.py" --stateful
"$python_eval" "$study/run.py" external --mapped --replay
"$python_eval" "$study/run.py" competition --mapped --replay
```

analysis.py 对照标准、开发仓基线、协议及外部清单摘要，核对原始请求与回答、真实回执、用量及无网络重放的决策指纹。它只核验已有结果，不触发重新询问模型。仅有一个未纳入研究的 pilot/sc7 冒烟报告。结果不含身份凭据。摘要用于发现改动，无法替代可信第三方签名。

## 重新生成静态对照与来源

```bash
export PYTHONPATH=src
study=experiments/standard_evaluation/study
python3 "$study/controls.py"
python3 "$study/controls.py" --stateful
python3 "$study/run.py" external --fetch
python3 "$study/run.py" competition
```

controls.py 只编译本脚本在临时目录生成的程序，保存五组实测输出、预期、源码及五种方法的判定。两组数据共用变换族。run.py 使用当前联合求解器。加 --original 复现第一轮与消融。--fetch 只下载固定提交归档，有本地副本时无需联网。按 external.json 校验归档哈希与展开文件。两棵外部树不参与编译。

## 模型实验

以下为可选的显式联网入口，读取本地 config.toml，发送筛选后的源码，产生平台用量。相同目录会复用已存在的请求。独立重复实验请使用不同工作副本，避免将缓存命中当作新样本。去掉 --online 后，read_controls.py 仅离线复放。run.py 需要显式传 --replay 才会复放。

```bash
export PYTHONPATH=src
study=experiments/standard_evaluation/study
python3 "$study/read_controls.py" --online
python3 "$study/read_controls.py" --stateful --online
python3 "$study/run.py" competition --mapped --online
python3 "$study/run.py" external --mapped --online
```

* --original 使用第一轮引用策略，目录为 semantic 或 qwen。省略 --original 和 --mapped 则在 revision 中按可被两次阅读共同定位的核心证据重评，并处理 Rust 兄弟模块导入。--rescore 仅离线使用原始请求，遇到新增请求会停止。--online 可复用旧请求并补齐缺少的调用。
* --mapped 使用当前带函数范围的证据包，写到 final。两轮历史外部验证额外使用了 --model qwen3.8-flash。逐阶段复放时保持阶段和模型选项，改用 --replay。算法版本和提示格式分开记录。
* 首轮 D1 分级修正前的测量存于 v1/controls。为避免混算，汇总使用重新编译后一致的程序和修正后的分级。新增人工复核队列只在离线重放中汇总为 triage.json。原判定保持不变。
* 真实内核最终展示报告在 delivery/replay/sc7 与 delivery/replay/mossos 下，由标准命令行 --replay final/semantic 对应仓库目录生成。每份报告均含判定与来源摘要。
