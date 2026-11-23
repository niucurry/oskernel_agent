import copy
import json

import pytest

from oskernel_agent.analysis.execution_evidence import object_digest
from oskernel_agent.analysis.study_results import analyze_study, task_digest
from oskernel_agent.cli.study_results import export_study


@pytest.fixture
def study():
    units = []
    for n, family, truth in [(1, 'family-a', True), (2, 'family-a', False), (3, 'family-b', True)]:
        units.append({'id': str(n), 'family_id': family, 'repository_sha256': ('a' if n < 3 else 'b') * 64,
                      'statement': f'claim {n}', 'scope': 'specified function', 'conditions': ['default config'],
                      'split': 'development', 'oracle': {'status': 'verified', 'kind': 'execution',
                          'label': truth, 'artifact_sha256': str(n) * 64, 'limitations': 'fixture only'}})
    protocol = {'version': 1, 'study_id': 'arithmetic-fixture-not-method-results',
                'data_origin': 'synthetic_fixture',
                'evaluation_split': 'development', 'prediction_schema': 'boolean_or_abstain',
                'methods': [{'id': k, 'implementation_sha256': s * 64} for k, s in [('baseline', 'c'), ('candidate', 'd')]],
                'repetitions': [0], 'units': units,
                'budget_per_run': {'max_model_requests': 2, 'max_total_tokens': 100,
                                   'max_wall_seconds': 10, 'max_execution_seconds': 5},
                'bootstrap': {'seed': 123, 'resamples': 200},
                'comparisons': [{'candidate': 'candidate', 'reference': 'baseline', 'role': 'primary'}]}
    records = []
    for unit in units:
        for method in protocol['methods']:
            records.append({'protocol_sha256': object_digest(protocol), 'unit_id': unit['id'],
                'unit_sha256': object_digest(unit), 'method_id': method['id'],
                'implementation_sha256': method['implementation_sha256'], 'repetition': 0,
                'status': 'completed', 'prediction': unit['oracle']['label'],
                'receipt_id': unit['id'] + '/' + method['id'], 'request_ledger_complete': True,
                'wall_seconds': 1, 'execution_seconds': .1, 'requests': [
                    {'segment': 'initial', 'sequence': 0, 'usage': {'prompt_tokens': 20,
                     'completion_tokens': 10, 'total_tokens': 30, 'reasoning_tokens': 8,
                     'prompt_cache_hit_tokens': 15}}]})
    return protocol, records


def rebind(protocol, records):
    for row in records:
        row['protocol_sha256'] = object_digest(protocol)
        unit = next(u for u in protocol['units'] if u['id'] == row['unit_id'])
        row['unit_sha256'] = object_digest(unit)


def test_failures_missing_and_abstentions_stay_in_the_denominator(study):
    protocol, records = study
    # baseline: correct, wrong, missing; candidate: abstain, failed, correct.
    records[2]['prediction'] = True
    records[1]['prediction'] = None
    records[3].update(status='failed', prediction=None)
    records.pop(4)
    result = analyze_study(protocol, records)
    b, c = (result['methods'][m]['micro'] for m in ('baseline', 'candidate'))
    assert (b['planned'], b['correct'], b['incorrect'], b['missing']) == (3, 1, 1, 1)
    assert b['coverage'] == 2 / 3 and b['conditional_accuracy'] == .5
    assert (c['planned'], c['correct'], c['abstained'], c['incomplete']) == (3, 1, 1, 1)
    assert c['coverage'] == 1 / 3 and c['conditional_accuracy'] == 1
    # 100% conditional accuracy does not hide that two thirds were unanswered.
    assert c['correct_fraction'] == 1 / 3
    assert 'baseline:missing_runs' in result['comparisons'][0]['validity_issues']
    assert result['methods']['baseline']['cost']['total_tokens'] is None


def test_family_pairing_is_not_claim_level_pseudoreplication(study):
    protocol, records = study
    # candidate is wrong only on family-b; micro difference -1/3, equal-family -1/2.
    records[-1]['prediction'] = False
    result = analyze_study(protocol, records)
    candidate = result['methods']['candidate']
    assert candidate['micro']['correct_fraction'] == 2 / 3
    assert candidate['family_macro']['correct_fraction'] == .5
    contrast = result['comparisons'][0]
    assert contrast['family_count'] == 2
    assert contrast['differences']['correct_fraction']['estimate'] == -.5
    assert contrast['differences']['correct_fraction']['percentile_interval_95'] == [-1, 0]
    assert analyze_study(protocol, records)['comparisons'] == result['comparisons']


def test_single_family_has_no_fabricated_interval(study):
    protocol, records = study
    protocol['units'] = protocol['units'][:2]
    records = records[:4]
    rebind(protocol, records)
    result = analyze_study(protocol, records)
    contrast = result['comparisons'][0]
    assert contrast['inference'] == 'too_few_families'
    assert contrast['differences']['coverage']['percentile_interval_95'] is None


def test_unknown_gold_remains_in_roster_without_becoming_false(study):
    protocol, records = study
    protocol['units'][0]['oracle'] = {'status': 'unresolved', 'label': None, 'limitations': 'pending adjudication'}
    rebind(protocol, records)
    result = analyze_study(protocol, records)
    m = result['methods']['candidate']['micro']
    assert (m['planned'], m['gold_known'], m['gold_unresolved']) == (3, 2, 1)
    assert m['correct'] == 2
    assert m['unscored_decisions'] == 1 and m['all_planned_coverage'] == 1
    assert 'unresolved_gold' in result['comparisons'][0]['validity_issues']


def test_all_unknown_gold_produces_no_accuracy_or_interval(study):
    protocol, records = study
    for unit in protocol['units']:
        unit['oracle'] = {'status': 'unresolved', 'label': None, 'limitations': 'no truth'}
    rebind(protocol, records)
    result = analyze_study(protocol, records)
    assert result['methods']['candidate']['micro']['conditional_accuracy'] is None
    assert result['comparisons'][0]['family_count'] == 0


def test_false_acceptance_and_false_rejection_are_not_conflated(study):
    protocol, records = study
    records[0]['prediction'] = False  # gold=True: wrong rejection
    records[2]['prediction'] = True  # gold=False: wrong acceptance
    m = analyze_study(protocol, records)['methods']['baseline']['micro']
    assert m['false_acceptances'] == m['false_rejections'] == 1
    assert m['false_acceptance_fraction'] == m['false_rejection_fraction'] == 1 / 3
    assert m['incorrect_fraction'] == 2 / 3


def test_shared_receipt_cannot_masquerade_as_independent_trials(study):
    protocol, records = study
    records[1]['receipt_id'] = records[0]['receipt_id']
    with pytest.raises(ValueError, match='复用'):
        analyze_study(protocol, records)


def test_not_started_remains_incomplete_even_with_known_zero_cost(study):
    protocol, records = study
    records[0].update(status='not_started', prediction=None, requests=[], wall_seconds=0, execution_seconds=0)
    result = analyze_study(protocol, records)
    assert result['methods']['baseline']['micro']['incomplete'] == 1
    assert 'baseline:unstarted_runs' in result['comparisons'][0]['validity_issues']


def test_repetitions_do_not_increase_independent_family_count(study):
    protocol, records = study
    protocol['repetitions'] = [0, 1]
    records += [dict(r, repetition=1, receipt_id=r['receipt_id'] + '/repeat') for r in records]
    rebind(protocol, records)
    result = analyze_study(protocol, records)
    assert result['planned_runs'] == 12 and result['comparisons'][0]['family_count'] == 2


def test_cost_sums_segments_without_double_counting_cache_or_reasoning(study):
    protocol, records = study
    records[0]['requests'].append(dict(records[0]['requests'][0], segment='continued'))
    result = analyze_study(protocol, records)
    cost = result['methods']['baseline']['cost']
    assert cost['recorded_model_requests'] == 4 and cost['total_tokens'] == 120
    assert cost['token_components']['prompt_tokens']['total'] == 80
    assert cost['token_components']['completion_tokens']['total'] == 40
    assert cost['token_components']['reasoning_tokens']['total'] == 32
    assert cost['token_components']['prompt_cache_hit_tokens']['total'] == 60
    assert cost['token_components']['prompt_cache_miss_tokens']['total'] is None
    assert not result['comparisons'][0]['validity_issues']


@pytest.mark.parametrize('fault', ['unknown_usage', 'incomplete_ledger', 'unknown_wall', 'over_tokens', 'over_requests'])
def test_cost_defects_never_become_zero_cost_or_valid_matched_budget(study, fault):
    protocol, records = study
    row = records[0]
    if fault == 'unknown_usage':
        row['requests'][0]['usage'] = None
    elif fault == 'incomplete_ledger':
        row['request_ledger_complete'] = False
    elif fault == 'unknown_wall':
        row['wall_seconds'] = None
    elif fault == 'over_tokens':
        row['requests'][0]['usage'] = {'prompt_tokens': 100, 'completion_tokens': 1, 'total_tokens': 101}
    else:
        row['requests'] = [dict(row['requests'][0], sequence=n) for n in range(3)]
    result = analyze_study(protocol, records)
    assert not result['comparisons'][0]['matched_budget_comparison_valid']
    # Keep the actual observed judgment even if the budget was violated.
    assert result['methods']['baseline']['micro']['correct'] == 3
    if fault in ('unknown_usage', 'incomplete_ledger'):
        assert result['methods']['baseline']['cost']['total_tokens'] is None
        assert result['methods']['baseline']['cost']['token_components']['prompt_tokens']['total'] is None


@pytest.mark.parametrize('fault', ['protocol', 'unit', 'implementation', 'duplicate_run', 'unknown_run',
                                 'duplicate_request', 'numeric_prediction', 'failed_prediction', 'bad_usage'])
def test_invalid_or_selectively_replaced_records_are_rejected(study, fault):
    protocol, records = study
    if fault in ('protocol', 'unit'):
        records[0][fault + '_sha256'] = 'f' * 64
    elif fault == 'implementation':
        records[0]['implementation_sha256'] = 'f' * 64
    elif fault == 'duplicate_run':
        records.append(copy.deepcopy(records[0]))
    elif fault == 'unknown_run':
        records[0]['unit_id'] = 'new'
    elif fault == 'duplicate_request':
        records[0]['requests'].append(copy.deepcopy(records[0]['requests'][0]))
    elif fault == 'numeric_prediction':
        records[0]['prediction'] = 1
    elif fault == 'failed_prediction':
        records[0]['status'] = 'failed'
    else:
        records[0]['requests'][0]['usage']['total_tokens'] = 999
    with pytest.raises(ValueError):
        analyze_study(protocol, records)


@pytest.mark.parametrize('fault', ['family_leakage', 'source_leakage', 'duplicate_unit', 'fake_gold', 'zero_repeats', 'nonfinite_budget'])
def test_protocol_rejects_known_leakage_and_invalid_gold(study, fault):
    protocol, records = study
    if fault == 'family_leakage':
        protocol['units'][0]['split'] = 'validation'
    elif fault == 'source_leakage':
        protocol['units'][2]['repository_sha256'] = protocol['units'][0]['repository_sha256']
    elif fault == 'duplicate_unit':
        protocol['units'].append(dict(protocol['units'][0], id='duplicate'))
    elif fault == 'fake_gold':
        protocol['units'][0]['oracle']['label'] = 1
    elif fault == 'zero_repeats':
        protocol['repetitions'] = []
    else:
        protocol['budget_per_run']['max_wall_seconds'] = float('inf')
    with pytest.raises(ValueError):
        analyze_study(protocol, records)


def test_offline_cli_preserves_inputs_and_refuses_overwrite(study, tmp_path):
    protocol, records = study
    p, r = tmp_path / 'protocol.json', tmp_path / 'records.json'
    p.write_text(json.dumps(protocol))
    r.write_text(json.dumps(records))
    before = p.read_bytes(), r.read_bytes()
    out = tmp_path / 'out'
    export_study(p, r, out)
    result = json.loads((out / 'analysis.json').read_text())
    assert result['planned_runs'] == 6 and result['recorded_runs'] == 6
    assert result['score_status'] == 'not_computed'
    assert '方法优越' in (out / 'analysis.md').read_text()
    assert before == (p.read_bytes(), r.read_bytes())
    with pytest.raises(ValueError, match='新目录'):
        export_study(p, r, out)


@pytest.fixture
def grouped_study(study):
    protocol, single_records = study
    protocol['version'] = 2
    for unit in protocol['units']:
        unit['task_id'] = 'task-' + unit['family_id']
    records = []
    for task_id in sorted({u['task_id'] for u in protocol['units']}):
        units = [u for u in protocol['units'] if u['task_id'] == task_id]
        for method in protocol['methods']:
            template = next(r for r in single_records if r['method_id'] == method['id'])
            row = {k: copy.deepcopy(v) for k, v in template.items()
                   if k not in ('unit_id', 'unit_sha256', 'prediction')}
            row.update(protocol_sha256=object_digest(protocol), task_id=task_id,
                       task_sha256=task_digest(task_id, units), receipt_id=task_id + '/' + method['id'],
                       predictions={u['id']: {'unit_sha256': object_digest(u), 'status': 'completed',
                                             'prediction': u['oracle']['label']} for u in units})
            records.append(row)
    return protocol, records


def test_shared_run_cost_is_charged_once_for_multiple_claims(grouped_study):
    protocol, records = grouped_study
    result = analyze_study(protocol, records)
    assert result['planned_runs'] == result['recorded_runs'] == 4
    assert result['planned_judgments'] == 6
    m = result['methods']['baseline']
    assert m['micro']['correct'] == 3 and m['cost']['planned_runs'] == 2
    assert m['cost']['total_tokens'] == 60 and m['cost']['recorded_model_requests'] == 2
    assert len(result['run_ledger']) == 4
    assert all('cost' not in r and 'run_id' in r for r in result['runs'])


def test_omitted_claim_does_not_remove_its_denominator_or_duplicate_cost(grouped_study):
    protocol, records = grouped_study
    records[0]['predictions'].pop('2')
    result = analyze_study(protocol, records)
    m = result['methods']['baseline']
    assert m['micro']['planned'] == 3 and m['micro']['incomplete'] == 1
    assert m['micro']['coverage'] == 2 / 3 and m['cost']['total_tokens'] == 60
    assert m['status_counts']['missing_prediction'] == 1
    assert m['run_status_counts'] == {'completed': 2}


def test_failed_shared_run_retains_all_claims_and_single_cost(grouped_study):
    protocol, records = grouped_study
    records[0].update(status='failed', predictions={})
    result = analyze_study(protocol, records)
    m = result['methods']['baseline']
    assert m['micro']['incomplete'] == 2 and m['cost']['total_tokens'] == 60
    assert m['run_status_counts']['failed'] == 1


def test_missing_shared_run_counts_one_missing_cost_and_two_missing_claims(grouped_study):
    protocol, records = grouped_study
    records.pop(0)
    result = analyze_study(protocol, records)
    m = result['methods']['baseline']
    assert result['recorded_runs'] == 3 and result['planned_runs'] == 4
    assert m['micro']['missing'] == 2 and m['run_status_counts']['missing'] == 1
    assert m['cost']['total_tokens'] is None and m['cost']['known_total_tokens'] == 30


@pytest.mark.parametrize('fault', ['task_binding', 'claim_binding', 'extra_claim', 'invalid_prediction',
                                 'failed_prediction', 'cross_family_task', 'legacy_prediction', 'missing_value'])
def test_shared_run_bindings_and_outcomes_are_strict(grouped_study, fault):
    protocol, records = grouped_study
    if fault == 'task_binding':
        records[0]['task_sha256'] = 'f' * 64
    elif fault == 'claim_binding':
        records[0]['predictions']['1']['unit_sha256'] = 'f' * 64
    elif fault == 'extra_claim':
        records[0]['predictions']['999'] = records[0]['predictions']['1']
    elif fault == 'invalid_prediction':
        records[0]['predictions']['1']['status'] = 'invalid'
    elif fault == 'failed_prediction':
        records[0]['status'] = 'failed'
    elif fault == 'legacy_prediction':
        records[0].update(status='failed', predictions={}, prediction=True)
    elif fault == 'missing_value':
        records[0]['predictions']['1'].pop('prediction')
    else:
        protocol['units'][2]['task_id'] = protocol['units'][0]['task_id']
    with pytest.raises(ValueError):
        analyze_study(protocol, records)
