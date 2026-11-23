import copy
import io
import zipfile

import pytest

from human_review import checked_form, compare, encoded, member
from oskernel_agent.analysis.execution_evidence import digest, object_digest


def form(packet_id, name='fixture-one'):
    return {'packet_id':packet_id,'reviewer_id':name,'independent_before_viewing_other_reviews_and_labels':True,
            'tasks':[{'id':'question','judgment':'true','conditions_sufficient':True,'reason':'fixture',
                      'evidence_sets':[[{'path':'a.c','start_line':2,'end_line':2,'quote':'  return 1;'}]]}]}


@pytest.mark.parametrize('fault',['quote','omitted','same_task','undeclared','scope','boolean_line'])
def test_review_form_requires_bound_inputs(fault):
    v=form('fixture')
    row=v['tasks'][0]
    if fault=='quote': row['evidence_sets'][0][0]['quote']='return 1;'
    if fault=='omitted': v['tasks']=[]
    if fault=='same_task': v['tasks'].append(copy.deepcopy(row))
    if fault=='undeclared': v['independent_before_viewing_other_reviews_and_labels']=False
    if fault=='scope': row['conditions_sufficient']=None
    if fault=='boolean_line': row['evidence_sets'][0][0]['start_line']=True
    with zipfile.ZipFile(io.BytesIO(),'w') as archive:
        member(archive,'source/a.c',b'int f(void) {\n  return 1;\n}\n')
        with pytest.raises(ValueError):
            checked_form(encoded(v),archive,'fixture',['question'])


def test_comparison_preserves_original_disagreement(tmp_path):
    public={'test':'explicit_synthetic_fixture'}
    identifier=object_digest(public)
    path=tmp_path/'packet.zip'
    with zipfile.ZipFile(path,'x') as archive:
        member(archive,'packet.json',encoded(public))
        member(archive,'tasks.json',encoded({'cases':[{'id':'question'}]}))
        member(archive,'source/a.c',b'int f(void) {\n  return 1;\n}\n')
    (tmp_path/'export.json').write_bytes(encoded({'packet_id':identifier,'archive_sha256':digest(path.read_bytes())}))
    first,second=tmp_path/'a.json',tmp_path/'b.json'
    first.write_bytes(encoded(form(identifier)))
    second.write_bytes(first.read_bytes())
    with pytest.raises(ValueError,match='Distinct'):
        compare(path,first,second,tmp_path/'duplicate')
    other=form(identifier,'fixture-two')
    other['tasks'][0].update(judgment='unknown',conditions_sufficient=None,evidence_sets=[])
    second.write_bytes(encoded(other))
    result=compare(path,first,second,tmp_path/'comparison')
    assert result['agreement_including_unknown']==0 and result['both_definite']==0
    assert result['rows'][0]['judgments']==['true','unknown']
    assert result['reference_evidence_adjudication']=='pending'
    assert (tmp_path/'comparison/original-1.json').read_bytes()==first.read_bytes()
