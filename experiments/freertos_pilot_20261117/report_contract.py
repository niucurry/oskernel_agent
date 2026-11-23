"""Freeze a FreeRTOS development checklist and extract judgments from accepted reports."""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

from oskernel_agent.analysis.claim_review import report_hash
from oskernel_agent.analysis.evaluation_assertions import check_assertions
from oskernel_agent.analysis.evidence_plan import load_evidence_plan, plan_requirements
from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json, repository_inventory
from oskernel_agent.engines.evidence_plan import bind_evidence_plan

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parent / 'freertos_posix_20261117'))
from compiled_canary import read_index

PUBLIC = ('tasks.json', 'FreeRTOSConfig.h', 'harness.c')
PACK_LIST_SHA = 'c9ddb73df34be15660883bd9a93c802774ad2d476daba52495b704c4758afe14'
HEAP = 'portable/MemMang/heap_4.c'
PREFIX = {'true': '成立：', 'false': '不成立：', 'unknown': '证据不足：'}
SUPPORTED = {'supported', 'adjudicated_supported'}

# These are named minimum reads selected by an evaluator for the fixed cases.
# One row per concrete definition avoids treating a macro reference as its definition.
GROUPS = {
    'create': ('xQueueCreate', 'xQueueGenericCreate', 'prvInitialiseNewQueue', 'xQueueGenericReset'),
    'send': ('xQueueGenericSend', 'prvCopyDataToQueue'),
    'receive': ('xQueueReceive', 'prvCopyDataFromQueue'),
    'returns': ('pdFALSE', 'pdTRUE', 'pdPASS', 'errQUEUE_EMPTY', 'errQUEUE_FULL'),
}
READS = {
    'queue_fifo_full': (*GROUPS['create'], 'xQueueSendToBack', *GROUPS['send'], *GROUPS['receive'],
                        'pdPASS', 'pdTRUE', 'errQUEUE_FULL'),
    'queue_peek': (*GROUPS['create'], 'xQueueSend', *GROUPS['send'], 'xQueuePeek', *GROUPS['receive']),
    'queue_empty': (*GROUPS['create'], 'xQueueReceive', 'pdPASS', 'pdTRUE', 'errQUEUE_EMPTY'),
    'binary_semaphore': ('xSemaphoreCreateBinary', 'xQueueGenericCreate', 'prvInitialiseNewQueue',
                         'xQueueGenericReset', 'xSemaphoreTake', 'xQueueSemaphoreTake', 'pdTRUE', 'errQUEUE_EMPTY'),
    'heap_lifecycle': ('pvPortMalloc', 'vPortFree', 'prvInsertBlockIntoFreeList',
                       'xPortGetFreeHeapSize', 'xPortGetMinimumEverFreeHeapSize'),
    'heap_oversize': ('pvPortMalloc', 'prvHeapInit'),
    'heap_free_null': ('vPortFree', 'xPortGetFreeHeapSize'),
    'scheduler_handoff': ('xTaskCreate', 'prvAddNewTaskToReadyList', 'xQueueSend', *GROUPS['send'],
                          *GROUPS['receive'], 'vTaskPlaceOnEventList', 'xTaskRemoveFromEventList', 'vTaskSwitchContext'),
}
HEADERS = {**dict.fromkeys(('xQueueCreate', 'xQueueSend', 'xQueueSendToBack'), 'include/queue.h'),
           **dict.fromkeys(('xSemaphoreCreateBinary', 'xSemaphoreTake'), 'include/semphr.h'),
           **dict.fromkeys(GROUPS['returns'], 'include/projdefs.h')}


def write_json(path: Path, value: object) -> None:
    with path.open('x', encoding='utf-8') as file:
        json.dump(value, file, ensure_ascii=False, indent=2, allow_nan=False)
        file.write('\n')


def header_range(repo: Path, path: str, name: str) -> tuple[int, int]:
    lines = (repo / path).read_text().splitlines()
    pattern = re.compile(r'^\s*#\s*define\s+' + re.escape(name) + r'\b')
    starts = [i for i, line in enumerate(lines) if pattern.match(line)]
    if len(starts) != 1:
        raise ValueError(f'Ambiguous or absent macro definition: {name}')
    first = last = starts[0]
    while lines[last].endswith('\\'):
        last += 1
        if last == len(lines):
            raise ValueError(f'Unterminated macro: {name}')
    return first + 1, last + 1


def freeze(repo: Path, acquisition: Path, index: Path, pack: Path, output: Path) -> dict:
    repo, acquisition, index, pack, output = [p.resolve() for p in (repo, acquisition, index, pack, output)]
    if output.exists() or any(output == p or p in output.parents or output in p.parents for p in (repo, index, pack, acquisition)):
        raise ValueError('Destination must be new and separate from inputs')
    pack_hashes = (pack / 'artifact-hashes.json').read_bytes()
    if digest(pack_hashes) != PACK_LIST_SHA:
        raise ValueError('Expected the frozen development task pack')
    public_hashes = {p: parse_json(pack_hashes)['public/' + p] for p in PUBLIC}
    if repository_inventory(pack / 'public') != public_hashes:
        raise ValueError('Public fixture changed')
    checked = read_index(repo, acquisition, index)
    tasks = parse_json((pack / 'public/tasks.json').read_bytes())['tasks']
    if ([t['scenario_id'] for t in tasks] != list(READS) or any(
            t['commit'] != checked['commit'] or t['repository_inventory_sha256'] != object_digest(checked['inventory'])
            for t in tasks)):
        raise ValueError('Task list or source snapshot differs from the compile index')
    sources = {}
    for unit in checked['units']:
        for f in unit['bound_functions']:
            sources.setdefault(f['symbol'], []).append((unit['path'], f['start_line'], f['end_line']))

    items = []
    for task in tasks:
        evidence = []
        for name in READS[task['scenario_id']]:
            if name in HEADERS:
                path = HEADERS[name]
                low, high = header_range(repo, path, name)
                purpose = '核对公开头文件中 ' + name + ' 的完整宏定义'
            else:
                if len(sources.get(name, [])) != 1:
                    raise ValueError(f'Expected one active compiled definition: {name}')
                path, low, high = sources[name][0]
                purpose = '核对固定配置中 ' + name + ' 的实现与本题条件'
            evidence.append({'id': name, 'path': path, 'purpose': purpose, 'start_line': low, 'end_line': high})
        predicate = json.dumps(task['predicate'], ensure_ascii=False, separators=(',', ':'))
        items.append({'id': task['id'], 'dimension': '固定配置 API 行为', 'question': task['statement'],
                      'scope': task['conditions'] + ' | ' + task['scope'],
                      'decision_rule': f'以给定配置和 harness.c 的场景 {task["scenario_id"]} 为前提。'
                                       f'所有 JSON 字段与指定值类型和值均相同才成立。{predicate}',
                      'score_effect': '只记录有限断言与证据状态。', 'on_insufficient': 'needs_review',
                      'evidence': evidence})
    output.mkdir(parents=True, mode=0o700)
    state = {'status': 'preparing', 'model_requests': 0}
    try:
        public = output / 'public'
        public.mkdir()
        for name in PUBLIC:
            shutil.copyfile(pack / 'public' / name, public / name)
        plan_path = public / 'evidence-plan.json'
        write_json(plan_path, {'version': 1, 'plan_id': 'freertos-posix-development-v1', 'items': items})
        plan = load_evidence_plan(repo, plan_path)
        targets = [e for item in plan['items'] for e in item['evidence']]
        if any(e['resolution'] != 'resolved' or e['requirements'][0]['scope'] != 'declared_lines'
               or e['sha256'] != checked['inventory'][e['path']] for e in targets):
            raise ValueError('Checklist did not resolve to the verified original bytes')
        write_json(output / 'original-plan.snapshot.json', plan)
        shutil.copyfile(Path(__file__), output / 'report_contract.py')
        write_json(output / 'contract.json', {'version': 1, 'phase': 'development', 'task_pack_list_sha256': PACK_LIST_SHA,
            'source_commit': checked['commit'], 'source_inventory_sha256': object_digest(checked['inventory']),
            'index_result_sha256': checked['index_result_sha256'], 'public_files': repository_inventory(public),
            'task_ids': [t['id'] for t in tasks], 'prefix': PREFIX, 'report_contract_sha256': digest(Path(__file__).read_bytes()),
            'source_qualification': 'ready_for_review', 'review_qualification': sorted(SUPPORTED),
            'original_snapshot_sha256': plan['snapshot_sha256'], 'plan_sha256': plan['plan_sha256'],
            'limitations': ['minimum_reads_chosen_on_development_data', 'no_independent_coverage_gold',
                            'six_unmapped_active_functions_and_partial_port', 'no_human_adjudication']})
        state.update(status='frozen', items=len(items), declared_targets=len(targets),
                     unique_ranges=len(plan_requirements(plan)), partial_targets=sum(e['parser_status']=='partial' for e in targets))
        write_json(output / 'artifact-hashes.json', repository_inventory(output))
    except BaseException as exc:
        state.update(status='failed', failure=f'{type(exc).__name__}: {exc}')
        raise
    finally:
        write_json(output / 'result.json', state)
    return state


def decode(statement: str, task: dict) -> str | None:
    return next((value for value, prefix in PREFIX.items() if statement == prefix + task['statement']), None)


def judgment_errors(tasks: list[dict], result: dict) -> list[str]:
    rows = result.get('evaluation_claims')
    if not isinstance(rows, list) or any(not isinstance(r, dict) for r in rows):
        return ['evaluation_claims 须为对象数组']
    by_id = {r['item_id']: r for r in rows if isinstance(r.get('item_id'), str)}
    if len(rows) != len(tasks) or set(by_id) != {t['id'] for t in tasks}:
        return ['每个预定题目须恰好有一个判断']
    errors = []
    for task in tasks:
        row = by_id[task['id']]
        value = decode(row.get('statement'), task)
        if value is None or (value == 'unknown' and row.get('assessment') != 'insufficient'):
            errors.append(task['id'] + ' 的 statement 须使用约定的前缀和完整题目；证据不足须声明 insufficient')
        if row.get('validation_need') != 'execution' or task['conditions'] not in (row.get('conditions') or []):
            errors.append(task['id'] + ' 须声明 execution 并完整列入预定场景条件')
    return errors


def bind(task, plan: dict, tasks: list[dict]) -> None:
    if [t['id'] for t in tasks] != [i['id'] for i in plan['items']]:
        raise ValueError('Task IDs and plan differ')
    bind_evidence_plan(task, plan, with_assertions=True)
    check = task.cache_validator

    def validate(result):
        shape = check(result)
        if shape is not True:
            return shape
        return '；'.join(judgment_errors(tasks, result)) or True

    task.cache_validator = validate
    task.user_request += ('\n本批按 tasks.json 的题目判断。每项 statement 逐字使用 成立：、不成立：、证据不足：'
                          ' 三个前缀之一加原题 statement 全文。conditions 数组须逐字列入本题 conditions。'
                          'validation_need 为 execution。证据不足时 assessment 为 insufficient。'
                          '给定配置和测试程序是题设，逐项使用实际源码核对判断。')


def extract(task, tasks: list[dict], accepted: dict, review: dict | None = None) -> dict:
    """Caller supplies the in-memory delivery returned by the author/revision path."""
    verdict = task.cache_validator(accepted)
    if accepted.get('_error') or verdict is not True:
        raise ValueError('Unaccepted report cannot become a prediction: ' + str(verdict))
    if review is not None and review.get('report_sha256') != report_hash(accepted):
        raise ValueError('Review belongs to another delivery')
    source = check_assertions(task.repo_path, task.evidence_plan, accepted, task.result_read_audit)
    reviewed = (check_assertions(task.repo_path, task.evidence_plan, accepted, task.result_read_audit, review)
                if review is not None else None)
    rows = []
    for i, (question, item) in enumerate(zip(tasks, source['items'], strict=True)):
        value = decode(item['statement'], question)
        if value is None or question['id'] != item['item_id']:
            raise ValueError('Final projection lost the frozen judgment or item identity')
        qualified = item['status'] == 'ready_for_review' and value != 'unknown'
        status = reviewed['items'][i]['status'] if reviewed else None
        rows.append({'unit_id': question['id'], 'claim_id': item['claim_id'], 'raw_prediction': value,
                     'source_prediction': value if qualified else 'unknown',
                     'review_prediction': value if qualified and status in SUPPORTED else 'unknown',
                     'source_status': item['status'], 'review_status': status,
                     'source_errors': item['errors'], 'unquoted_targets': item['unquoted_targets']})
    return {'version': 1, 'report_sha256': source['report_sha256'], 'snapshot_sha256': source['snapshot_sha256'],
            'source_assertions': source, 'reviewed_assertions': reviewed, 'predictions': rows}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ('repo', 'acquisition', 'index', 'pack', 'output'):
        parser.add_argument('--' + argument, type=Path, required=True)
    print(json.dumps(freeze(**vars(parser.parse_args())), ensure_ascii=False))
