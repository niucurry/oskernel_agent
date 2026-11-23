import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location('threadx_measurement', Path(__file__).with_name('run.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
case = {'id':'case', 'expected_observation':{'code':0}, 'predicate':{'code':0}}


def receipt(value):
    return {'timed_out':False, 'returncode':0, 'stdout':value,
            'stderr':'kernel_enter case\napp_entered case\nobservation_finished case\n'}


def test_execution_can_contradict_predeclared_expectation():
    measured = runner.classify(receipt('{"code":1}'), case)
    assert measured['status'] == 'observed' and not measured['matches_predicted_observation']
    assert runner.result_for(case, [measured,measured])['label'] is False


@pytest.mark.parametrize('changes,status', [
    ({'timed_out':True},'timed_out'), ({'returncode':3},'execution_error'),
    ({'stderr':'app_entered case\n'},'unexpected_phase_output'),
    ({'stdout':'{"code":false}'},'invalid_output'), ({'stdout':'{"code":0,"code":1}'},'invalid_output')
])
def test_missing_or_ambiguous_evidence_stays_unknown(changes,status):
    measured = runner.classify(dict(receipt('{"code":0}'),**changes),case)
    assert measured['status']==status and runner.result_for(case,[measured,measured])['label'] is None


def test_disagreement_and_missing_repetition_stay_in_denominator():
    yes, no = [runner.classify(receipt(value),case) for value in ('{"code":0}','{"code":1}')]
    assert runner.result_for(case,[yes,no])['status']=='inconsistent'
    assert runner.result_for(case,[yes])['status']=='unresolved'
    assert runner.result_for(case,[])['label'] is None
