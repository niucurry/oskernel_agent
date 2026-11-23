"""Analyze evaluator-owned protocol and run ledgers without model calls."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from ..analysis.execution_evidence import digest, parse_json
from ..analysis.study_results import analyze_study


def export_study(protocol_path: Path, records_path: Path, output: Path) -> dict:
    if output.exists():
        raise ValueError('输出须为新目录，不能覆盖历史分析')
    protocol_bytes, records_bytes = protocol_path.read_bytes(), records_path.read_bytes()
    protocol, records = parse_json(protocol_bytes), parse_json(records_bytes)
    result = analyze_study(protocol, records)
    result['input_files'] = {'protocol_sha256': digest(protocol_bytes), 'records_sha256': digest(records_bytes)}
    output.mkdir(parents=True, mode=0o700)
    (output / 'analysis.json').write_text(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False), encoding='utf-8')
    lines = [f"# 实验统计：{protocol['study_id']}", '',
             ('**合成统计夹具：下列记录与 token 数仅用于核对算法，不是模型实验结果或实际费用。**'
              if protocol['data_origin'] == 'synthetic_fixture' else '数据来源声明：真实观测；来源真实性仍需评测方审计。'), '',
             f"预定 {result['planned_runs']} 次运行，记录 {result['recorded_runs']} 次；"
             f"断言判断共有 {result['planned_judgments']} 个预定格子。共享运行的成本只计一次。",
             '未知金标准、失败和缺失单独报告。数值评分未计算；不自动判定方法优越。', '',
             '| 方法 | 有金标准／预定判断 | 正确 | 错误接受／错误否定 | 拒判 | 未完成／缺失 | 覆盖率 | 已判断准确率 | 总 token |',
             '| --- | --- | --- | --- | --- | --- | --- | --- | --- |']
    percent = lambda v: '未知' if v is None else f'{v:.1%}'
    for name, method in result['methods'].items():
        m, cost = method['micro'], method['cost']
        tokens = str(cost['total_tokens']) if cost['total_tokens'] is not None else f"不完整（已知 {cost['known_total_tokens']}）"
        label = name.replace('|', '\\|').replace('\n', ' ')
        lines.append(f"| {label} | {m['gold_known']}/{m['planned']} | {m['correct']} | "
                     f"{m['false_acceptances']}/{m['false_rejections']} | "
                     f"{m['abstained']} | {m['incomplete']}/{m['missing']} | {percent(m['coverage'])} | "
                     f"{percent(m['conditional_accuracy'])} | {tokens} |")
    lines.extend(['', '覆盖率＝已判断数／有金标准的预定断言判断数；已判断准确率＝正确数／已判断数。',
                  '未知金标准仍计入总清单；其判断数量及全清单覆盖率另存 JSON，不用于准确率。',
                  '家族等权配对差值与描述性重采样区间见 JSON；预算违规或成本缺失不会被静默排除。',
                  '同源家族与标签来自评测方；文件哈希不能证明预注册、盲评或数据独立性。'])
    (output / 'analysis.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    return {'output': str(output), 'planned_runs': result['planned_runs'], 'recorded_runs': result['recorded_runs'],
            'comparison_validity': [c['validity_issues'] for c in result['comparisons']]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('protocol', 'records', 'output'):
        parser.add_argument('--' + key, type=Path, required=True)
    args = parser.parse_args()
    try:
        result = export_study(args.protocol, args.records, args.output)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(1, f'研究统计失败：{exc}\n')
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
