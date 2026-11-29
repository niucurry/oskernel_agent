"""Offline analysis of a frozen, paired Boolean-claim evaluation protocol.

The evaluator supplies gold labels and family assignments; this module cannot
authenticate either. Missing runs, abstentions, unknown gold and incomplete costs
remain visible. No model calls, automatic scores, or claims of method superiority.
"""

from __future__ import annotations

import math
import random
from collections import Counter, defaultdict
from statistics import fmean

from .execution_evidence import object_digest

METRICS = ('correct_fraction', 'incorrect_fraction', 'coverage',
           'false_acceptance_fraction', 'false_rejection_fraction')


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def sha(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in '0123456789abcdef' for c in value)


def number(value: object) -> bool:
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def task_digest(task_id: str, units: list[dict]) -> str:
    return object_digest({'task_id': task_id, 'units': sorted(units, key=lambda u: u['id'])})


def validate_protocol(protocol: dict) -> dict:
    require(isinstance(protocol, dict) and type(protocol.get('version')) is int
            and protocol['version'] in (1, 2), '研究协议 version 必须为 1 或 2')
    require(text(protocol.get('study_id')), '缺少 study_id')
    require(protocol.get('data_origin') in ('synthetic_fixture', 'observed'), '须声明合成夹具或真实观测来源')
    require(protocol.get('evaluation_split') in ('development', 'validation'), '须指定分析划分')
    require(protocol.get('prediction_schema') == 'boolean_or_abstain', '当前只支持固定断言的布尔判断／拒判')
    methods = protocol.get('methods')
    require(isinstance(methods, list) and 2 <= len(methods) <= 30, '须有 2–30 个冻结方法')
    method_map = {}
    for method in methods:
        require(isinstance(method, dict) and text(method.get('id'))
                and method['id'] not in method_map and sha(method.get('implementation_sha256')),
                '方法 ID 重复或实现版本未固定')
        method_map[method['id']] = method
    repetitions = protocol.get('repetitions')
    require(isinstance(repetitions, list) and 1 <= len(repetitions) <= 100
            and all(type(v) is int and v >= 0 for v in repetitions)
            and len(set(repetitions)) == len(repetitions), '重复编号须为不重复的非负整数')
    budget = protocol.get('budget_per_run')
    require(isinstance(budget, dict), '须冻结共同的每次运行预算上限')
    for name in ('max_model_requests', 'max_total_tokens'):
        require(type(budget.get(name)) is int and budget[name] >= 0, f'{name} 必须为非负整数')
    for name in ('max_wall_seconds', 'max_execution_seconds'):
        require(number(budget.get(name)), f'{name} 必须为有限非负数')
    units = protocol.get('units')
    require(isinstance(units, list) and 1 <= len(units) <= 10000, '评价单元清单无效')
    unit_map, families, revisions, identities, task_owners = {}, {}, {}, set(), {}
    for unit in units:
        require(isinstance(unit, dict) and all(text(unit.get(k)) for k in ('id', 'family_id', 'statement', 'scope'))
                and unit['id'] not in unit_map and sha(unit.get('repository_sha256')), '评价单元标识或版本无效')
        split, family = unit.get('split'), unit['family_id']
        require(split in ('train', 'development', 'validation'), '评价单元划分无效')
        require(families.get(family, split) == split, '同一家族不得跨数据划分')
        families[family] = split
        identity = (family, split)
        revision = unit['repository_sha256']
        require(revisions.get(revision, identity) == identity, '相同源码版本不能更名后跨家族或划分')
        revisions[revision] = identity
        if protocol['version'] == 2:
            require(text(unit.get('task_id')), '共享运行协议须为每条断言指定 task_id')
            owner = family, split, revision
            require(task_owners.get(unit['task_id'], owner) == owner,
                    '同一任务不能混用仓库版本、家族或数据划分')
            task_owners[unit['task_id']] = owner
        require(isinstance(unit.get('conditions'), list) and bool(unit['conditions'])
                and all(text(v) for v in unit['conditions']), '断言须明确成立条件')
        question = object_digest({k: unit[k] for k in ('repository_sha256', 'statement', 'scope', 'conditions')})
        require(question not in identities, '同一源码／断言／条件不得重复列为独立评价单元')
        identities.add(question)
        oracle = unit.get('oracle')
        require(isinstance(oracle, dict) and oracle.get('status') in ('verified', 'unresolved')
                and text(oracle.get('limitations')), '须明确金标准状态及局限')
        if oracle['status'] == 'verified':
            require(type(oracle.get('label')) is bool and sha(oracle.get('artifact_sha256'))
                    and oracle.get('kind') in ('execution', 'adjudicated_human', 'source_inspected_catalog'),
                    '已核验标签须有外部依据和版本')
        else:
            require(oracle.get('label') is None, '未解决的金标准不能偷偷带入标签')
        unit_map[unit['id']] = unit
    selected = {k: v for k, v in unit_map.items() if v['split'] == protocol['evaluation_split']}
    require(bool(selected), '本划分没有评价单元')
    require(len(selected) * len(methods) * len(repetitions) <= 200000, '预定运行数量超过本分析器上限')
    comparisons = protocol.get('comparisons')
    require(isinstance(comparisons, list) and bool(comparisons), '须预先声明比较对象')
    seen = set()
    for pair in comparisons:
        require(isinstance(pair, dict) and isinstance(pair.get('candidate'), str)
                and isinstance(pair.get('reference'), str), '比较对象无效')
        key = pair['candidate'], pair['reference']
        require(key[0] in method_map and key[1] in method_map and key[0] != key[1] and key not in seen,
                '比较对象未知、相同或重复')
        require(pair.get('role') in ('primary', 'exploratory'), '须区分主要与探索比较')
        seen.add(key)
    bootstrap = protocol.get('bootstrap')
    require(isinstance(bootstrap, dict) and type(bootstrap.get('seed')) is int
            and type(bootstrap.get('resamples')) is int and 100 <= bootstrap['resamples'] <= 10000,
            '须固定重采样种子和次数（100–10000）')
    require(bootstrap['resamples'] * len({u['family_id'] for u in selected.values()}) <= 2_000_000,
            '家族重采样工作量过大，请减少重采样次数或分开协议')
    tasks = defaultdict(list)
    for unit in selected.values():
        tasks[unit['task_id'] if protocol['version'] == 2 else unit['id']].append(unit)
    return {'methods': method_map, 'units': selected, 'repetitions': repetitions, 'tasks': dict(tasks)}


def _cost(row: dict, budget: dict) -> dict:
    requests = row.get('requests')
    require(isinstance(requests, list), '须列出全部模型请求记录；无请求时使用空列表')
    known_tokens = unknown = 0
    component_keys = ('prompt_tokens', 'completion_tokens', 'prompt_cache_hit_tokens',
                      'prompt_cache_miss_tokens', 'reasoning_tokens')
    components = {k: 0 for k in component_keys}
    component_known = {k: True for k in component_keys}
    identities = set()
    for request in requests:
        require(isinstance(request, dict) and text(request.get('segment'))
                and type(request.get('sequence')) is int and request['sequence'] >= 0, '请求分段／编号无效')
        identity = request['segment'], request['sequence']
        require(identity not in identities, '同一分段内的请求重复；不能合并或重复计费')
        identities.add(identity)
        usage = request.get('usage')
        if usage is None:
            unknown += 1
            component_known = {k: False for k in component_keys}
            continue
        require(isinstance(usage, dict) and all(type(usage.get(k)) is int and usage[k] >= 0
                for k in ('prompt_tokens', 'completion_tokens', 'total_tokens')), '请求用量无效')
        require(usage['total_tokens'] == usage['prompt_tokens'] + usage['completion_tokens'], '总 token 与输入输出不一致')
        for key, bound in (('prompt_cache_hit_tokens', 'prompt_tokens'),
                           ('prompt_cache_miss_tokens', 'prompt_tokens'), ('reasoning_tokens', 'completion_tokens')):
            if key in usage:
                require(type(usage[key]) is int and 0 <= usage[key] <= usage[bound], f'{key} 必须已包含在对应总量内')
        if 'prompt_cache_hit_tokens' in usage and 'prompt_cache_miss_tokens' in usage:
            require(usage['prompt_cache_hit_tokens'] + usage['prompt_cache_miss_tokens'] == usage['prompt_tokens'],
                    '缓存命中与未命中之和必须等于输入 token')
        for key in component_keys:
            if key not in usage:
                component_known[key] = False
            else:
                components[key] += usage[key]
        known_tokens += usage['total_tokens']
    wall, execution = row.get('wall_seconds'), row.get('execution_seconds')
    require(wall is None or number(wall), '运行耗时无效')
    require(execution is None or number(execution), '执行验证耗时无效')
    # Completeness is an evaluator-ledger declaration; not inferred from HTTP 200.
    require(type(row.get('request_ledger_complete')) is bool, '须声明请求账本是否完整')
    require(row['status'] != 'not_started' or not requests, '未启动的运行不能已有模型请求')
    complete = row['request_ledger_complete'] and not unknown and wall is not None and execution is not None
    exceeded = []
    for name, actual, cap in [('model_requests', len(requests), budget['max_model_requests']),
                              ('total_tokens', known_tokens, budget['max_total_tokens']),
                              ('wall_seconds', wall, budget['max_wall_seconds']),
                              ('execution_seconds', execution, budget['max_execution_seconds'])]:
        if actual is not None and actual > cap:
            exceeded.append(name)
    return {'model_requests': len(requests), 'known_total_tokens': known_tokens,
            'total_tokens': known_tokens if row['request_ledger_complete'] and not unknown else None,
            'requests_without_usage': unknown, 'request_ledger_complete': row['request_ledger_complete'],
            'wall_seconds': wall, 'execution_seconds': execution,
            'token_components': {k: {'known': components[k], 'complete': component_known[k] and row['request_ledger_complete']}
                                 for k in component_keys},
            'complete': complete, 'exceeded': exceeded}


def _metrics(rows: list[dict]) -> dict:
    known = [r for r in rows if r['gold_known']]
    counts = Counter(r['outcome'] for r in known)
    n = len(known)
    decided = counts['correct'] + counts['incorrect']
    false_accepts = sum(r['prediction'] is True and r['gold_label'] is False for r in known)
    false_rejections = sum(r['prediction'] is False and r['gold_label'] is True for r in known)
    all_decided = sum(type(r['prediction']) is bool for r in rows)
    return {'planned': len(rows), 'gold_known': n, 'gold_unresolved': len(rows) - n,
            'correct': counts['correct'], 'incorrect': counts['incorrect'],
            'abstained': counts['abstained'], 'incomplete': counts['incomplete'],
            'missing': counts['missing'], 'decided': decided,
            'all_planned_decisions': all_decided,
            'all_planned_coverage': all_decided / len(rows) if rows else None,
            'unscored_decisions': sum(type(r['prediction']) is bool for r in rows if not r['gold_known']),
            'false_acceptances': false_accepts, 'false_rejections': false_rejections,
            'false_acceptance_fraction': false_accepts / n if n else None,
            'false_rejection_fraction': false_rejections / n if n else None,
            'correct_fraction': counts['correct'] / n if n else None,
            'incorrect_fraction': counts['incorrect'] / n if n else None,
            'coverage': decided / n if n else None,
            'conditional_accuracy': counts['correct'] / decided if decided else None,
            'all_gold_unresolved': n == 0}


def _quantile(sorted_values: list[float], p: float) -> float:
    pos = (len(sorted_values) - 1) * p
    low = int(pos)
    high = min(low + 1, len(sorted_values) - 1)
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * (pos - low)


def analyze_study(protocol: dict, records: list[dict]) -> dict:
    design = validate_protocol(protocol)
    protocol_sha = object_digest(protocol)
    require(isinstance(records, list), '运行记录须为列表')
    indexed, receipt_ids = {}, set()
    grouped = protocol['version'] == 2
    key_field = 'task_id' if grouped else 'unit_id'
    for row in records:
        require(isinstance(row, dict) and row.get('protocol_sha256') == protocol_sha, '运行记录与冻结协议不匹配')
        require(isinstance(row.get(key_field), str) and row[key_field] in design['tasks']
                and isinstance(row.get('method_id'), str) and row['method_id'] in design['methods']
                and type(row.get('repetition')) is int and row['repetition'] in design['repetitions'],
                '运行记录不在预定组合内')
        task_units = design['tasks'][row[key_field]]
        if grouped:
            require(not any(k in row for k in ('unit_id', 'unit_sha256', 'prediction')),
                    '共享运行不能混入旧版单断言字段')
            require(row.get('task_sha256') == task_digest(row['task_id'], task_units), '共享任务断言／金标准版本不匹配')
        else:
            require(row.get('unit_sha256') == object_digest(task_units[0]), '运行记录的断言／金标准版本不匹配')
        require(row.get('implementation_sha256') == design['methods'][row['method_id']]['implementation_sha256'],
                '方法实现版本不匹配')
        key = row[key_field], row['method_id'], row['repetition']
        require(key not in indexed, '同一预定运行存在多个结果，不能择优或覆盖')
        require(row.get('status') in ('completed', 'failed', 'budget_exhausted', 'not_started'), '运行状态无效')
        if grouped:
            predictions = row.get('predictions')
            require(isinstance(predictions, dict) and set(predictions) <= {u['id'] for u in task_units},
                    '共享任务的判断必须对应预定断言')
            require(row['status'] == 'completed' or not predictions, '失败运行不能同时提交有效判断')
            for unit_id, decision in predictions.items():
                require(isinstance(decision, dict)
                        and decision.get('unit_sha256') == object_digest(design['units'][unit_id]), '判断绑定的断言版本不符')
                require(decision.get('status') in ('completed', 'invalid'), '逐断言输出状态无效')
                require('prediction' in decision
                        and (decision['prediction'] is None or type(decision['prediction']) is bool),
                        '判断须为布尔值或 null 拒判')
                require(decision['status'] == 'completed' or decision.get('prediction') is None,
                        '无效输出不能同时带有效判断')
        else:
            prediction = row.get('prediction')
            require(prediction is None or type(prediction) is bool, '判断须为布尔值或 null 拒判')
            require(row['status'] == 'completed' or prediction is None, '失败运行不能同时提交有效判断')
        require(text(row.get('receipt_id')), '须指定评测方运行记录标识')
        require(row['receipt_id'] not in receipt_ids, '同一运行记录不能复用为独立试次或重复计算成本')
        receipt_ids.add(row['receipt_id'])
        indexed[key] = (row, _cost(row, protocol['budget_per_run']))
    rows, run_ledger = [], {}
    for unit_id, unit in design['units'].items():
        for method in design['methods']:
            for repetition in design['repetitions']:
                task_id = unit['task_id'] if grouped else unit_id
                run_key = task_id, method, repetition
                run_id = object_digest(run_key)
                entry = indexed.get(run_key)
                row, cost = entry if entry else ({'status': 'missing', 'prediction': None}, None)
                run_ledger[run_id] = {'run_id': run_id, 'task_id': task_id, 'method_id': method,
                                      'repetition': repetition, 'status': row['status'], 'cost': cost,
                                      'receipt_id': row.get('receipt_id')}
                oracle = unit['oracle']
                known = oracle['status'] == 'verified'
                status, prediction = row['status'], row.get('prediction')
                if grouped and status == 'completed':
                    decision = row['predictions'].get(unit_id)
                    status = decision['status'] if decision else 'missing_prediction'
                    prediction = decision.get('prediction') if decision else None
                outcome = ('missing' if status == 'missing' else 'incomplete' if status != 'completed'
                           else 'abstained' if prediction is None else 'unscored' if not known
                           else 'correct' if prediction == oracle['label'] else 'incorrect')
                rows.append({'unit_id': unit_id, 'family_id': unit['family_id'], 'method_id': method,
                             'repetition': repetition, 'gold_known': known,
                             'gold_label': oracle.get('label'), 'status': status,
                             'prediction': prediction, 'outcome': outcome, 'cost': cost,
                             'receipt_id': row.get('receipt_id'), 'run_id': run_id})
    methods = {}
    for method in design['methods']:
        selected = [r for r in rows if r['method_id'] == method]
        families = defaultdict(list)
        for row in selected:
            families[row['family_id']].append(row)
        family_metrics = {key: _metrics(value) for key, value in sorted(families.items())}
        eligible = [v for v in family_metrics.values() if not v['all_gold_unresolved']]
        budget_runs = [r for r in run_ledger.values() if r['method_id'] == method]
        costs = [r['cost'] for r in budget_runs if r['cost'] is not None]
        budget_run_count = len(budget_runs)
        methods[method] = {'micro': _metrics(selected), 'family_metrics': family_metrics,
            'family_macro': {key: fmean(f[key] for f in eligible) if eligible else None for key in METRICS},
            'eligible_families': len(eligible), 'total_families': len(families),
            'status_counts': dict(Counter(r['status'] for r in selected)),
            'run_status_counts': dict(Counter(r['status'] for r in budget_runs)),
            'cost': {'recorded_model_requests': sum(c['model_requests'] for c in costs),
                     'known_total_tokens': sum(c['known_total_tokens'] for c in costs),
                     'total_tokens': (sum(c['total_tokens'] for c in costs)
                                      if len(costs) == budget_run_count and all(c['total_tokens'] is not None for c in costs) else None),
                     'complete_runs': sum(c['complete'] for c in costs), 'planned_runs': budget_run_count,
                     'requests_without_usage': sum(c['requests_without_usage'] for c in costs),
                     'token_components': {k: {
                         'known': sum(c['token_components'][k]['known'] for c in costs),
                         'total': (sum(c['token_components'][k]['known'] for c in costs)
                                   if len(costs) == budget_run_count and all(c['token_components'][k]['complete'] for c in costs) else None)}
                         for k in ('prompt_tokens', 'completion_tokens', 'prompt_cache_hit_tokens',
                                   'prompt_cache_miss_tokens', 'reasoning_tokens')},
                     'exceeded_runs': sum(bool(c['exceeded']) for c in costs)}}
    contrasts = []
    for pair in protocol['comparisons']:
        candidate, reference = methods[pair['candidate']], methods[pair['reference']]
        families = [name for name, v in candidate['family_metrics'].items() if not v['all_gold_unresolved']]
        deltas = {metric: [candidate['family_metrics'][f][metric] - reference['family_metrics'][f][metric]
                           for f in families] for metric in METRICS}
        rng = random.Random(protocol['bootstrap']['seed'])
        distributions = {k: [] for k in METRICS}
        if len(families) >= 2:
            for _ in range(protocol['bootstrap']['resamples']):
                sample = [rng.randrange(len(families)) for _ in families]
                for metric in METRICS:
                    distributions[metric].append(fmean(deltas[metric][i] for i in sample))
        issues = []
        for method_id in (pair['candidate'], pair['reference']):
            m = methods[method_id]
            if m['micro']['missing'] or m['status_counts'].get('missing', 0):
                issues.append(method_id + ':missing_runs')
            if m['status_counts'].get('not_started', 0):
                issues.append(method_id + ':unstarted_runs')
            if m['cost']['complete_runs'] != m['cost']['planned_runs']:
                issues.append(method_id + ':cost_incomplete')
            if m['cost']['exceeded_runs']:
                issues.append(method_id + ':budget_exceeded')
        if any(r['method_id'] == pair['candidate'] and not r['gold_known'] for r in rows):
            issues.append('unresolved_gold')
        contrasts.append(dict(pair, family_count=len(families), validity_issues=issues,
            matched_budget_comparison_valid=not issues,
            differences={metric: {'estimate': fmean(deltas[metric]) if families else None,
                'percentile_interval_95': ([_quantile(sorted(distributions[metric]), p) for p in (.025, .975)]
                                           if distributions[metric] else None)} for metric in METRICS},
            inference='descriptive_paired_family_bootstrap' if len(families) >= 2 else 'too_few_families',
            multiplicity_adjusted=False))
    if grouped:
        # Costs live in run_ledger only; per-claim judgments reference that run.
        rows = [{k: v for k, v in r.items() if k != 'cost'} for r in rows]
    return {'version': protocol['version'], 'study_id': protocol['study_id'], 'protocol_sha256': protocol_sha,
            'data_origin': protocol['data_origin'],
            'evaluation_split': protocol['evaluation_split'], 'planned_runs': len(run_ledger),
            'planned_judgments': len(rows), 'run_ledger': list(run_ledger.values()),
            'recorded_runs': len(records), 'methods': methods, 'comparisons': contrasts, 'runs': rows,
            'score_status': 'not_computed', 'method_superiority': 'not_automatically_determined',
            'limitations': ['gold_labels_and_family_assignments_are_evaluator_inputs',
                            'hash_binding_does_not_prove_preregistration_or_blinding',
                            'unknown_gold_retained_and_reported_separately',
                            'ledger_completeness_requires_external_request_audit',
                            'finite_sample_bootstrap_is_descriptive_not_a_success_gate',
                            'multiple_comparisons_not_adjusted', 'no_verified_score_mapping']}
