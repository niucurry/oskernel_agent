# Contiki-NG 原生构建的八项有限行为

在 Contiki-NG v4.9 的固定提交上，八项事前登记的断言有四项为真、四项为假。每题用了两个新进程，16 次执行中每一对的全部原始观测字段相同。四种接口的结果如下，所有初始化和调用前提均已在该次执行中核对。[逐题原始观测](/home/niu/agent-contiki-evidence-20261120/finite-01/execution/result.json) · [独立复算与全部原始文件摘要](/home/niu/agent-contiki-evidence-20261120/raw-verification-01.json)

| 题目 | 调用与观察 | 有限真值 |
| --- | --- | --- |
| event_fifo | 已启动的进程依次收到 17、29，投递成功两次，驱动八次后队列为空 | 真 |
| poll_twice | 调度前连续 poll 两次，只发生一次 poll 回调 | 假 |
| ring_fifo | 先写入 9 和 14，首次读取得到 9 | 真 |
| ring_empty | 写入 9 后连续读取，结果依次为 9、−1 | 假 |
| pool_reuse | 两块都已分配，归还其一后再分配一次成功 | 真 |
| pool_two | 同样只归还一块，再连续分配两次，第一次成功、第二次失败 | 假 |
| list_front | 先将两个节点依次加入空链表，再将第三个节点压入表头，查询得到第三个节点 | 真 |
| list_pop | 已核对两个节点的初始顺序，弹出首节点后长度为 1 | 假 |

## 登记、版本和执行条件

八条中文断言、选择四类接口的规则、每题两次及失败处理已在获取上游之前登记，摘要为 `e78da7930d71b4468d9180044d32432e162c33578ec5c0ce3a59118bee72594b`。登记和冻结的时间由本机记录。固定上游提交为 `c20b12cd2db707d6c07918f8b26cfeb52cf298ca`，核对了 2,483 个普通 Git 文件和 15 个未获取的子模块引用。[早期登记](/home/niu/agent-contiki-evidence-20261120/enrollment-receipt.json) · [题目与失败规则](../../experiments/contiki_native_20261120/enrollment.json) · [固定上游版本](https://github.com/contiki-ng/contiki-ng/tree/c20b12cd2db707d6c07918f8b26cfeb52cf298ca)

第二次冻结时八个标签均为空。该快照绑定了测试程序、判定规则、隔离运行器、工具文件摘要和 GCC 发现的 25 个上游输入。GCC 13 使用官方 native 配置头、四份原始 C 实现及一个测试程序，链接出宿主 x86-64 ELF。执行前后复核了原始仓库和实际编译输入。每个测试进程使用只读的工作目录、独立命名空间、清空的环境和 5 秒时限。[冻结清单](/home/niu/agent-contiki-evidence-20261120/finite-01/freeze.json) · [可执行文件及 16 个实现入口定位](/home/niu/agent-contiki-evidence-20261120/finite-01/execution/binary.json) · [上游 native 平台说明](https://docs.contiki-ng.org/en/release-v4.9/doc/platforms/native.html)

复算从单独的 stdout、stderr、调用回执、编译器依赖文件和 ELF 符号重建结果。快照 SHA-256 为 `846edc41e1c5245c8b358eb4f2f93de2f17e1e1122326b097dafbb079c41bb5b`，ELF 为 `271541ed5275f31c926881c65cf92e49de6b72b1b83c00c8789db859e5727538`，结果为 `b3debbe3abe156b2bb2a1d44b653c4fa570d7f44191bbc18457cdee854775a67`。下面的命令从既有材料复算，在新的外部文件中保存回执。

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
  /home/niu/agent-recall-probe-20261029/venv/bin/python \
  experiments/contiki_native_20261120/verify.py \
  --frozen /home/niu/agent-contiki-evidence-20261120/finite-01 \
  --sha256 846edc41e1c5245c8b358eb4f2f93de2f17e1e1122326b097dafbb079c41bb5b \
  --output /tmp/contiki-v49-verification-new.json
```

## 家族划分和适用范围

12 份旧协议没有出现登记中的家族别名。历史样本有 Mynewt 30 个文件、RIOT 7、RT-Thread 62、ChibiOS 43、NuttX 299、ThreadX 197、FreeRTOS 811、SC7 237。逐一复核实际文件与各自清单后，与本次 25 个编译输入比较，1,686 个历史样本文件中整文件字节相同数为零。NuttX 的许可证明确记载七个 6LoWPAN 文件继承了部分 Contiki 代码，七个路径均未进入 NuttX 的 299 文件样本，本次编译也没有取用网络实现。Contiki 与 Contiki-NG 仍按一个家族计。局部复制、未归档工作和模型预训练接触情况未知。[逐仓库核对及许可证位置](/home/niu/agent-contiki-evidence-20261120/finite-01/exposure.json) · [NuttX 的上游归属说明](https://github.com/apache/nuttx/blob/3bf704ad13285ab681e41fb6f90213c552b131de/LICENSE#L7083-L7104)

ThreadX 先前开发样本中已有这次所需的全部 14 个实现。Contiki-NG 在上述已审查材料下可以保留为候选留出家族。团队已查看这里的行为标签，后续比较须记录谁能访问标签、固定受试策略和独立分析规则。该次运行的研究对象是指定配置下的协作调度及数据结构，网络、完整系统启动、硬件和并发时序均在观测范围之外。尚无这八题的真实模型预测、同预算方法差异或独立真人评分。[ThreadX 家族更正](threadx-execution-2026-11-19.md)

10 项判定器预检全部通过。首次包含这 10 项的扩大回归为 1,054 项通过、22 项跳过，`tests/test_ai_detect.py` 因缺少 `torch` 产生 1 个收集错误。此次阶段新增外部模型请求为零。[预检 XML](/home/niu/agent-contiki-evidence-20261120/preflight-tests-01.xml) · [当次扩大回归 XML](/home/niu/agent-contiki-evidence-20261120/full-regression-01.xml)

## 同预算上限的源码选择

在获取路径计数之前，对四个原始 C 文件完整解析得到 37 个函数，并冻结两组选择的每个函数、原文行范围和字节数。第一组按各场景预列的 API 名选择完整函数。第二组从相同的头两个接口出发，加入一层可定位的直接调用，再回填其余接口。两组都在 1,024、4,096 字节上限分别装入完整函数，跳过装不下的函数。接口名由本项目据公开的测试程序选定，这项实验测量已有接口线索下的源码定位。[源码选择协议](../../experiments/contiki_native_20261120/coverage_protocol.json) · [采样前冻结的全部选择](/home/niu/agent-contiki-evidence-20261120/coverage-01/selections.json)

原构建只追加 GCC 的 `--coverage`。每个题目另用一个独立目录和一个新进程，八次行为输出分别与此前该题的两次未加计数的观察完全一致。计数以原始四个 C 文件中 GCC 在指定优化配置下报告的正执行次数为准，函数内一行含多个基本块时，行命中只说明其中有代码执行。下表对每题先按文件和行号去重；同一行在不同场景执行分别计入各场景的分母。[首次覆盖结果](/home/niu/agent-contiki-evidence-20261120/coverage-01/execution/result.json) · [GCC 计数格式与优化说明](https://gcc.gnu.org/onlinedocs/gcc-13.4.0/gcc/Invoking-Gcov.html)

| 每题字节上限 | 选择规则 | 已选中且执行的行／实际执行行 | 已选中且执行的行／已选可计数行 | 8 题实际选入源码字节 |
| ---: | --- | ---: | ---: | ---: |
| 1,024 | 仅接口 | 134/293（45.73%） | 134/139 | 7,058 |
| 1,024 | 接口加一层调用 | 137/293（46.76%） | 137/155 | 7,677 |
| 4,096 | 仅接口 | 216/293（73.72%） | 216/221 | 13,034 |
| 4,096 | 接口加一层调用 | 243/293（82.94%） | 243/280 | 16,704 |

| 场景 | 实际执行行数 | 1,024 字节命中行，接口／加一层 | 4,096 字节命中行，接口／加一层 |
| --- | ---: | ---: | ---: |
| event_fifo | 68 | 14／14 | 36／41 |
| poll_twice | 64 | 21／27 | 31／47 |
| ring_fifo | 19 | 5／5 | 19／19 |
| ring_empty | 19 | 5／5 | 19／19 |
| pool_reuse | 26 | 15／15 | 26／26 |
| pool_two | 26 | 15／15 | 26／26 |
| list_front | 35 | 29／26 | 29／35 |
| list_pop | 36 | 30／30 | 30／30 |

小预算时 1 题增加、1 题减少、6 题相同。`list_front` 加入 `list_remove` 后，余量装不下 `list_add`。大预算时 3 题增加、5 题相同，同时多装入 3,670 字节。两档中选中但未执行的行均有增加。这个结果支持依任务和预算检查选择代价，对按相同实际字节比较的策略效率、模型真实阅读和错误接受率仍缺直接观测。研究只涉及一个家族，8 道题与 32 个统计格子仍共享同一批实现。此处没有根据结果修改受试策略。

另一程序从八个目录的原始计数与编译说明重新导出 32 份 GCC JSON，用原始源码字节重算全部分项。冻结 SHA-256 为 `1bcd38f75b52a3cf4f3039440cf8ba8d4bc1b0f8d8ce619cbfa8f9300b57b45c`，结果为 `5e74af86123d35c991dd7f21e2588f34a481553bf77ff341a7295339ac792583`。[逐项独立复算](/home/niu/agent-contiki-evidence-20261120/coverage-verification-01.json) · [可复用核对程序](../../experiments/contiki_native_20261120/verify_coverage.py)

加入覆盖选择检查后的扩大回归有 1,069 项通过、22 项跳过、1 项因缺少 `torch` 未能收集。本地真实 OpenCode 加脚本模型联调 15 项全部通过。原验收两段成本、源码、交付清理和两项错误 ID 再次复核，回执与先前逐字节一致。[当前扩大回归](/home/niu/agent-contiki-evidence-20261120/coverage-full-01.xml) · [当前本地联调](/home/niu/agent-recall-pairs-20261119/length-opencode-01.xml) · [旧验收复核](/home/niu/agent-contiki-evidence-20261120/acceptance-closure-01/result.json)

## 相同实际源码字节的对照

11 月 21 日在此前已知的八题和执行路径上固定了新的比较规则。对每题每档，沿用两组原先选定的函数和顺序，把两份源码都取到共同能提供的最大前缀长度。输入按真实源文件字节写出，各自单独记录偏移与行号；末尾不足一行的部分占预算，主分析只给完整行信用。每一对的实际输入字节严格相同。该比较测量既有函数顺序的前缀，提供给模型时的文件定位提示、真实 token 和模型理解均未在此测量。[固定规则](../../experiments/contiki_native_20261120/matched_bytes_protocol.json) · [32 份实际源码的来源清单](/home/niu/agent-audit-allocation-20261121/contiki-bytes-01/views.json)

| 名义上限 | 八题各组实际字节合计 | 仅接口命中／执行行 | 加一层命中／执行行 | 加一层后增加／减少／相同的题数 | 仅接口／加一层选中但未执行的可计数行 |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1,024 | 7,058 | 134/293 | 123/293 | 1／2／5 | 5／17 |
| 4,096 | 13,034 | 216/293 | 187/293 | 0／3／5 | 5／16 |

小档的八个配对中，`poll_twice` 从 21 行变为 23 行，`event_fifo` 从 14 行变为 7 行，`list_front` 从 29 行变为 23 行。大档的这三题依次从 31 到 17、36 到 28、29 到 22。其他五题在两档均相同。全部 16 对都是仅接口组原选取的输入较短或等长；按其长度裁切后，加一层组在两档合计各保留 22、31 个完整函数，仅接口组则为 29、42 个。两者末尾处理和完整函数数的差异属于所测顺序的一部分。即使把只见部分字节的执行行全部给分，加一层组也只达到 123 和 188 行。原先大档的增加 27 行出现在多读 3,670 字节的条件，相同实际字节下观察到的是减少 29 行。[逐题对照](/home/niu/agent-audit-allocation-20261121/contiki-bytes-01/result.json)

独立程序按字节偏移重建 32 个输入文件，并从原始 GCC 计数重新导出 32 份编译单元数据。八题的带计数输出与各自两次原行为输出均一致。此次新增受试程序运行和外部模型请求均为零。[独立复算及半行上界](/home/niu/agent-audit-allocation-20261121/contiki-bytes-01/independent.json) · [七项字节边界测试](/home/niu/agent-audit-allocation-20261121/contiki-bytes-01/source-tests.xml)

```sh
python3 -B experiments/contiki_native_20261120/verify_matched_bytes.py \
  --directory /home/niu/agent-audit-allocation-20261121/contiki-bytes-01 \
  --result-sha256 2d8e5257b9a0f0388d15fde4b4501fed1c42db59b4c1d3503301faf3388c5e5d \
  --output "$(mktemp -d)/contiki-matched.json"
```
