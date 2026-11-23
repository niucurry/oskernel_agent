"""Import explicitly supplied evaluator receipts without executing repository code.

The external manifest is trusted evaluator input, not an authentication mechanism.
Hashes bind a particular report, plan, source inventory and receipt bundle. They
cannot prove who ran a process or establish a natural-language counterexample.
"""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path, PurePosixPath


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def object_digest(value: object) -> str:
    return digest(json.dumps(value, ensure_ascii=False, sort_keys=True,
                             allow_nan=False).encode())


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _sha(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def _unique_object(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        _require(key not in result, f"JSON 重复字段：{key}")
        result[key] = value
    return result


def _bad_constant(value: str) -> None:
    raise ValueError(f"JSON 非有限数字：{value}")


def parse_json(data: bytes | str) -> object:
    return json.loads(data, object_pairs_hook=_unique_object, parse_constant=_bad_constant)


def _inside(root: Path, relative: str) -> Path:
    _require(_text(relative), "文件路径必须是非空相对路径")
    path = PurePosixPath(relative)
    _require(not path.is_absolute() and '..' not in path.parts and str(path) == relative
             and relative != '.' and '\\' not in relative, "不允许路径逃逸或非规范路径")
    current = root
    for part in path.parts:
        current = current / part
        _require(not current.is_symlink(), f"不接受符号链接：{relative}")
    _require(current.is_file(), f"文件缺失：{relative}")
    return current


def repository_inventory(repo: Path) -> dict[str, str]:
    """All regular files except .git and __pycache__; symlinks fail closed."""
    result = {}
    for path in sorted(repo.rglob('*')):
        relative = path.relative_to(repo)
        if {'.git', '__pycache__'}.intersection(relative.parts):
            continue
        _require(not path.is_symlink(), f"源码清单不接受符号链接：{relative}")
        if path.is_file():
            result[relative.as_posix()] = digest(path.read_bytes())
    _require(bool(result), "源码清单为空")
    return result


def _receipt(value: object) -> dict:
    _require(isinstance(value, dict), "执行记录须为对象")
    _require(isinstance(value.get('argv'), list) and bool(value['argv'])
             and all(_text(v) for v in value['argv']), "执行记录缺少命令数组")
    _require(type(value.get('returncode')) is int and type(value.get('timed_out')) is bool,
             "执行记录缺少明确退出码和超时状态")
    _require(isinstance(value.get('stdout'), str) and isinstance(value.get('stderr'), str),
             "执行记录缺少 stdout/stderr")
    elapsed = value.get('elapsed_seconds')
    _require(type(elapsed) in (int, float) and math.isfinite(elapsed) and elapsed >= 0,
             "执行记录缺少有效耗时")
    return value


def _target(report: dict, entry: dict, plan: dict) -> dict:
    route = entry.get('node_path')
    _require(isinstance(route, list) and len(route) <= 30, "断言节点路径无效")
    node = report
    for part in route:
        if isinstance(node, dict) and isinstance(part, str) and part in node:
            node = node[part]
        elif isinstance(node, list) and type(part) is int and 0 <= part < len(node):
            node = node[part]
        else:
            raise ValueError("断言节点与报告不匹配")
    _require(isinstance(node, dict), "断言节点必须是对象")
    if entry.get('kind') == 'evaluation_item':
        section = node.get('evaluation_assertions') or {}
        _require(section.get('snapshot_sha256') == plan['snapshot_sha256']
                 and section.get('plan_sha256') == plan['plan_sha256'], "评价项清单版本不匹配")
        candidates = [c for c in section.get('items', []) if c.get('item_id') == entry.get('id')]
        _require(any(i['id'] == entry.get('id') for i in plan['items']), "评价项不在清单中")
        text_key = 'statement'
    elif entry.get('kind') == 'reviewed_claim':
        candidates = [c for c in (node.get('claim_review') or {}).get('claims', [])
                      if c.get('id') == entry.get('id')]
        text_key = 'text'
    else:
        raise ValueError("目标须为 evaluation_item 或 reviewed_claim")
    _require(len(candidates) == 1, "断言缺失或重复")
    row = candidates[0]
    _require(object_digest(row) == entry.get('sha256'), "断言文本、条件或验证版本不匹配")
    return {'id': entry['id'], 'kind': entry['kind'], 'node_path': route,
            'claim_sha256': entry['sha256'], 'text': row[text_key],
            'source_status': row['status'], 'scope': row.get('scope', ''),
            'conditions': row.get('conditions', []), 'source_errors': row.get('errors', []),
            'historical_execution_status': row.get('execution_status', 'not_recorded')}


def verify_execution_evidence(repo: Path, report_path: Path, plan_path: Path,
                              manifest_path: Path) -> dict:
    """Recompute observations from pinned stdout, keeping source decisions intact.

    Nothing is imported implicitly from the model report. The caller must select
    a trusted external manifest; all referenced artifacts are relative to it.
    """
    repo = repo.resolve()
    paths = [p.resolve() for p in (report_path, plan_path, manifest_path)]
    _require(repo.is_dir(), "源码仓库不存在")
    _require(all(repo != p and repo not in p.parents for p in paths),
             "报告、清单和执行证据须由评测方保存在被评仓库之外")
    report_path, plan_path, manifest_path = paths
    inputs = [p.read_bytes() for p in paths]
    report, plan, manifest = [parse_json(b) for b in inputs]
    _require(all(isinstance(v, dict) for v in (report, plan, manifest)), "输入必须为 JSON 对象")
    _require(type(manifest.get('version')) is int and manifest['version'] == 1,
             "执行清单 version 必须为 1")
    _require(_text(manifest.get('experiment_id')), "执行清单缺少 experiment_id")
    _require(manifest.get('report_file_sha256') == digest(inputs[0]), "报告文件版本不匹配")
    _require(manifest.get('plan_file_sha256') == digest(inputs[1]), "评价清单文件版本不匹配")
    _require(_sha(plan.get('snapshot_sha256')) and _sha(plan.get('plan_sha256'))
             and manifest.get('plan_snapshot_sha256') == plan['snapshot_sha256'], "评价清单快照不匹配")
    inventory = repository_inventory(repo)
    _require(inventory == manifest.get('source_files'), "源码文件集合或内容已改变")
    for item in plan['items']:
        for evidence in item['evidence']:
            if evidence.get('sha256'):
                _require(inventory.get(evidence['path']) == evidence['sha256'], "源码与评价清单不匹配")
    protocol = manifest.get('protocol')
    _require(isinstance(protocol, dict) and _text(protocol.get('scope'))
             and protocol.get('dataset_role') in ('development', 'held_out', 'unspecified')
             and isinstance(protocol.get('limitations'), list) and bool(protocol['limitations'])
             and all(_text(v) for v in protocol['limitations']), "执行范围或局限未声明")
    # Dataset role and claim interpretations are evaluator declarations, not
    # statistically or semantically certified by this importer.
    hashes = manifest.get('artifacts')
    _require(isinstance(hashes, dict) and 1 <= len(hashes) <= 2000, "执行产物清单无效")
    artifacts = {}
    for name, sha in hashes.items():
        _require(_sha(sha), "产物哈希无效")
        data = _inside(manifest_path.parent, name).read_bytes()
        _require(digest(data) == sha, f"执行产物内容已改变：{name}")
        artifacts[name] = data

    def receipt(name: str) -> dict:
        _require(isinstance(name, str) and name in artifacts, "记录未绑定到产物清单")
        return _receipt(parse_json(artifacts[name]))

    prerequisites = manifest.get('prerequisites')
    _require(isinstance(prerequisites, list) and bool(prerequisites)
             and all(isinstance(p, str) for p in prerequisites)
             and len(set(prerequisites)) == len(prerequisites), "须列出不重复的构建或环境准备记录")
    prerequisite_results = []
    for name in prerequisites:
        r = receipt(name)
        prerequisite_results.append({'receipt': name, 'passed': r['returncode'] == 0 and not r['timed_out']})
    prerequisites_passed = all(r['passed'] for r in prerequisite_results)
    targets = manifest.get('targets')
    _require(isinstance(targets, list) and 1 <= len(targets) <= 200, "目标清单无效")
    output, identities = {}, set()
    for entry in targets:
        _require(isinstance(entry, dict) and _text(entry.get('key')) and entry['key'] not in output,
                 "目标 key 缺失或重复")
        row = _target(report, entry, plan)
        identity = object_digest([row['node_path'], row['kind'], row['id']])
        _require(identity not in identities, "同一断言不得重复列入目标清单")
        identities.add(identity)
        output[entry['key']] = dict(row, key=entry['key'], cases=[], score_status='not_computed')
    cases = manifest.get('cases')
    _require(isinstance(cases, list) and len(cases) <= 1000, "场景清单无效")
    case_ids, used_receipts, checked = set(), set(), []
    for case in cases:
        _require(isinstance(case, dict) and _text(case.get('id')) and case['id'] not in case_ids,
                 "场景 ID 缺失或重复")
        case_ids.add(case['id'])
        _require(_text(case.get('conditions')) and isinstance(case.get('expected'), dict),
                 "场景须包含具体条件和预期 JSON 观测")
        relations = case.get('relations')
        _require(isinstance(relations, dict) and bool(relations) and set(relations) <= set(output),
                 "场景引用了未知目标")
        for relation in relations.values():
            _require(isinstance(relation, dict) and relation.get('kind') in ('observation', 'counterexample')
                     and _text(relation.get('interpretation')), "须由评测方声明观测与断言的关系")
        r = receipt(case.get('receipt'))
        _require(case['receipt'] not in used_receipts and case['receipt'] not in prerequisites,
                 "场景不能复用同一执行记录或准备记录")
        used_receipts.add(case['receipt'])
        _require(r['argv'] == case.get('argv'), "执行命令与场景绑定不符")
        actual = None
        if not prerequisites_passed:
            status = 'prerequisite_failed'
        elif r['timed_out']:
            status = 'timed_out'
        elif r['returncode'] != 0:
            status = 'execution_error'
        else:
            try:
                actual = parse_json(r['stdout'])
                # JSON booleans and numbers must not compare equal (True == 1).
                status = 'matched' if object_digest(actual) == object_digest(case['expected']) else 'mismatched'
            except (ValueError, TypeError):
                status = 'invalid_output'
        row = {'id': case['id'], 'conditions': case['conditions'], 'expected': case['expected'],
               'actual': actual, 'status': status, 'receipt': case['receipt'],
               'receipt_sha256': hashes[case['receipt']], 'returncode': r['returncode'],
               'timed_out': r['timed_out'], 'elapsed_seconds': r['elapsed_seconds'], 'relations': relations}
        checked.append(row)
        for target in relations:
            output[target]['cases'].append(case['id'])
    for key, target in output.items():
        linked = [c for c in checked if key in c['relations']]
        counterexamples = [c['id'] for c in linked if c['status'] == 'matched'
                           and c['relations'][key]['kind'] == 'counterexample']
        target['counterexample_cases'] = counterexamples
        target['matched_cases'] = [c['id'] for c in linked if c['status'] == 'matched']
        target['unresolved_cases'] = [c['id'] for c in linked if c['status'] != 'matched']
        target['execution_status'] = ('counterexample_observed' if counterexamples else
                                      'execution_inconclusive' if target['unresolved_cases'] else
                                      'bounded_observations' if linked else 'not_run')
    # Detect concurrent edits of the subject and pinned inputs before returning.
    _require(repository_inventory(repo) == inventory, "检查期间源码发生变化")
    _require(all(p.read_bytes() == data for p, data in zip(paths, inputs)), "检查期间输入发生变化")
    _require(all(digest(_inside(manifest_path.parent, n).read_bytes()) == h for n, h in hashes.items()),
             "检查期间执行记录发生变化")
    return {'version': 1, 'experiment_id': manifest['experiment_id'], 'status': 'receipts_verified',
            'manifest_sha256': digest(inputs[2]), 'report_file_sha256': digest(inputs[0]),
            'report_content_sha256': object_digest(report), 'plan_file_sha256': digest(inputs[1]),
            'plan_snapshot_sha256': plan['snapshot_sha256'], 'source_inventory_sha256': object_digest(inventory),
            'source_file_count': len(inventory), 'protocol': protocol, 'prerequisites': prerequisite_results,
            'targets': list(output.values()), 'cases': checked, 'score_status': 'not_computed',
            'historical_report_updated': False,
            'limitations': ['evaluator_manifest_is_trusted_input_not_authenticated_execution',
                            'counterexample_relation_is_evaluator_declared',
                            'finite_observations_do_not_prove_whole_claim',
                            'undeclared_targets_remain_unexecuted', 'no_verified_score_mapping']}
