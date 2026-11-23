# 固定 FreeRTOS POSIX 端口开发实验

使用未修改的 V11.1.0 固定提交和评测方配置，验证 8 个有限 API 条件；不是硬件验证、模型比较或独立金标准。协议 v2 在退出前保留阶段观测，但仍要求成功退出及完整一致输出，超时不能用部分结果替代。

历史结果、失败和诊断范围见 [研究记录](../../docs/research/freertos-execution-2026-11-17.md)。首次 7 项符合／1 项超时永久保留；新增阶段记录后的 8 项符合不能称修复偶发超时。

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src \
/home/niu/agent-recall-probe-20261029/venv/bin/python \
experiments/freertos_posix_20261117/run.py \
  --repo /home/niu/agent-independent-data-20261117/FreeRTOS-Kernel \
  --acquisition /home/niu/agent-independent-data-20261117/acquisition.json \
  --output /path/to/new/evaluator-directory
```

仅在有新的验证目的时使用新输出目录，不反复运行到成功。预检绑定 811 文件清单、提交及固定协议，缺工具即拒绝，无下载／安装或无隔离回退。源码／全部原始回执／编译产物／资源限额冻结留档；源码只读执行，0 模型请求。

`cancellation_diagnostic.py` 是独立的三个辅助函数定序诊断，同样接收以上三个参数。它在评测方程序中包装条件等待并用 join 选择取消完成顺序；不是完整内核重现，不能直接当作首次超时根因证明。第三项预期超时是被保留的阻塞观察。

`canary_compatibility.py` 同样接收三个参数，运行一次固定三组编译（不执行 subject）：原文、canary、等字节普通注释。生产插入器只接收完整解析的 3/9 文件，37 函数／106 标记。首次对照中 27 次预处理与 3 次编译完成，三组预处理文本及完整二进制逐字节相同。结果仅对应固定配置；不等于模型效果、等 token 控制或其余 6 个 partial 文件已支持。

`compiled_index.py` 也接收三个参数，输出仅限固定配置的编译视图与原文函数绑定，不插入标记或改变生产资格。首次 9 单元运行建立 128 个绑定，保留 6 个活跃但未绑定函数、1 个没有活跃函数的单元和 1 个编译视图解析失败单元。每项记录原文及编译范围／哈希；不能用无绑定推断不存在。最新 54 项相关检查包含错文件、错行、缺原文函数、全局解析失败和收尾读取异常。

`compiled_canary.py` 额外要求 `--index /path/to/compiled-index-01`。它重新核验索引，再复现编译视图，使用绑定到活跃行的位置生成候选。固定 128 函数／361 标记，保留 19 个省略位置；新三组预处理和二进制都完全一致后，才记录固定配置下的编译兼容性。原型不改变生产 partial 拒绝行为，也不执行 subject／调用模型。首次因私有文件写入 API 用错而失败，修复后一次完整对照通过；两目录均保留，最新相关检查 63 项通过。清单自身只标记 provisional，不能跳过最终结果和回执验证使用。
