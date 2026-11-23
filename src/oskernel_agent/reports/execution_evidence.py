"""An additive view of evaluator-supplied execution evidence, without new scores."""

from __future__ import annotations

import json
from html import escape

from ..analysis.execution_evidence import object_digest


def render_execution_evidence(evidence: dict, report: dict) -> str:
    """Only accept an explicitly passed, version-matching host verification result.

    Never discover this object inside model-authored report fields. The caller
    must obtain it with verify_execution_evidence using its trusted manifest.
    """
    if (evidence.get('status') != 'receipts_verified'
            or evidence.get('report_content_sha256') != object_digest(report)):
        raise ValueError('执行证据未核对或对应其他报告版本')
    esc = lambda value: escape(str(value), quote=True)
    labels = {'counterexample_observed': '指定条件下观察到反例（关系由评测方判定）',
              'bounded_observations': '取得有限条件下的行为观测',
              'execution_inconclusive': '执行证据未解决', 'not_run': '尚未运行'}
    case_labels = {'matched': '观测符合预设', 'mismatched': '观测与预设不同',
                   'timed_out': '执行超时', 'execution_error': '进程异常退出',
                   'invalid_output': '输出无效', 'prerequisite_failed': '构建或准备失败'}
    rows = []
    for target in evidence['targets']:
        rows.append(f"<tr><td>{esc(target['id'])}</td><td>{esc(target['text'])}"
                    f"<br>原范围：{esc(target['scope'] or '普通报告结论，见原文')}"
                    f"<br>原条件：{esc('；'.join(target['conditions']))}</td>"
                    f"<td>源码状态：{esc(target['source_status'])}"
                    f"<br>原执行状态：{esc(target['historical_execution_status'])}"
                    f"<br>原证据缺口：{esc('；'.join(target['source_errors']) or '见原报告')}</td>"
                    f"<td>{esc(labels[target['execution_status']])}"
                    f"<br>符合预设：{len(target['matched_cases'])}/{len(target['cases'])}；"
                    f"未解决：{len(target['unresolved_cases'])}"
                    '<br>分数未计算；原状态未改写</td></tr>')
    cases = []
    for case in evidence['cases']:
        relations = '；'.join(f"{key}：{r['interpretation']}" for key, r in case['relations'].items())
        actual = json.dumps(case['actual'], ensure_ascii=False, sort_keys=True)
        expected = json.dumps(case['expected'], ensure_ascii=False, sort_keys=True)
        cases.append(f"<tr><td>{esc(case['id'])}</td><td>{esc(case['conditions'])}</td>"
                     f"<td>{esc(case_labels[case['status']])}<br>预设：<code>{esc(expected)}</code>"
                     f"<br>实际：<code>{esc(actual)}</code></td><td>{esc(relations)}"
                     f"<br>记录：{esc(case['receipt'])}<br>SHA-256：{esc(case['receipt_sha256'])}</td></tr>")
    protocol = evidence['protocol']
    preparation = '；'.join(f"{r['receipt']}：{'完成' if r['passed'] else '失败'}"
                          for r in evidence['prerequisites'])
    return ('<section data-execution-evidence="true"><h2>独立执行证据补充</h2>'
            '<p>本节为评测方明确提供的执行记录。有限场景符合预设观测不等于代码质量通过，'
            '不证明整条断言，也不补齐原有读取或引用缺口。反例关系由评测方解释；'
            '哈希核对用于绑定版本，不能独立证明运行来源。未列出的断言仍未执行验证。</p>'
            f"<p>实验：{esc(evidence['experiment_id'])}；数据用途声明：{esc(protocol['dataset_role'])}。"
            f"范围：{esc(protocol['scope'])}<br>限制：{esc('；'.join(protocol['limitations']))}</p>"
            f"<p>构建及环境准备：{esc(preparation)}</p>"
            '<table><thead><tr><th>目标</th><th>原断言</th><th>原验证状态</th><th>新增行为证据</th></tr></thead>'
            f"<tbody>{''.join(rows)}</tbody></table>"
            '<h3>场景和原始记录</h3><table><thead><tr><th>场景</th><th>条件</th><th>观测</th><th>解释及出处</th>'
            f"</tr></thead><tbody>{''.join(cases)}</tbody></table>"
            f"<p>原报告 SHA-256：{esc(evidence['report_file_sha256'])}<br>"
            f"执行清单 SHA-256：{esc(evidence['manifest_sha256'])}</p></section>")


def render_execution_document(evidence: dict, report: dict) -> str:
    body = render_execution_evidence(evidence, report)
    return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>独立执行证据补充</title><style>'
            'body{font:16px/1.6 sans-serif;margin:2rem;color:#17202a}'
            'table{border-collapse:collapse;width:100%;font-size:14px}'
            'th,td{border:1px solid #ccd1d1;padding:.5rem;vertical-align:top;overflow-wrap:anywhere}'
            'th{background:#edf2f7}code{white-space:pre-wrap}</style></head><body>' + body + '</body></html>')
