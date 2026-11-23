"""Export blinded public material and compare two independently supplied review forms."""
from __future__ import annotations

import argparse
import json
import os
import zipfile
from collections import Counter
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import digest, object_digest, parse_json

GUIDE = """# ThreadX 源码独立审查

请独立阅读 tasks.json 的八个断言、完整的 source/ 仓库及 harness.c。题目的范围、调用顺序、参数和执行条件固定。先逐项记录自己的判断及依据，再接触其他审查者、模型或评测方的结果。可以从本包进行自己的构建或观测，请在 execution_notes 中写明命令、环境和局限。

将 form.json 复制到本地填写。reviewer_id 使用自己的审查标识，独立完成后再填写独立性声明。judgment 取 true、false 或 unknown 三个字符串之一。用布尔值或 null 记录 conditions_sufficient。证据不足可填 unknown 并说明缺口。每个确定判断至少给出一个能够支持该判断的充分证据组合。在 evidence_sets 中，每组为一份引用数组，组内引用共同使用，组间为可替代证据组合。引用写 path、start_line、end_line、quote。path 相对 source/，quote 逐字复制完整原文行并保留缩进。若需要依赖测试程序，可用 @harness.c 作为 path。reason 说明从代码到断言的推理，limitations 记录仍不确定的条件。按原题 ID 返回所有题目。

官方 Linux GNU 例程的 ARCH64=1 选项选择本机 64 位构建。测量条件为默认 API 错误检查开启、单个自动启动的应用线程、非等待调用和每题一个新进程。此表采集有限行为和证据范围判断。未分配竞赛分数。
"""


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(data):
    return (json.dumps(data,ensure_ascii=False,indent=2)+'\n').encode()


def member(archive, name, data, mode=0o100644):
    info=zipfile.ZipInfo(name, date_time=(1980,1,1,0,0,0))
    info.create_system=3
    info.external_attr=mode << 16
    archive.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)


def pack(frozen, expected_sha, output):
    spec_bytes=(frozen/'freeze.json').read_bytes()
    require(digest(spec_bytes)==expected_sha,'Unexpected freeze')
    spec=parse_json(spec_bytes)
    src=Path(spec['repo'])
    files=parse_json((frozen/'upstream-tree.json').read_bytes())
    require(object_digest(files)==spec['upstream_sha256'],'Unexpected upstream inventory')
    tasks, harness = [(frozen/'public'/p).read_bytes() for p in ('tasks.json','harness.c')]
    require(digest(tasks)==spec['inputs']['public/tasks.json'] and digest(harness)==spec['inputs']['public/harness.c'],
            'Public input differs')
    public={'commit':spec['commit'],'source_tree_sha256':spec['upstream_sha256'],'tasks_sha256':digest(tasks),
            'harness_sha256':digest(harness),'review_schema':1,'guide_sha256':digest(GUIDE.encode())}
    version=object_digest(public)
    template={'packet_id':version,'reviewer_id':'','independent_before_viewing_other_reviews_and_labels':None,
              'tasks':[{'id':t['id'],'judgment':None,'conditions_sufficient':None,'evidence_sets':[],
                        'reason':'','execution_notes':'','limitations':''} for t in parse_json(tasks)['cases']]}
    output.mkdir(parents=True,mode=0o700,exist_ok=False)
    path=output/'threadx-review.zip'
    with zipfile.ZipFile(path,'x') as archive:
        for name,data in (('审查说明.md',GUIDE.encode()),('packet.json',encoded(public)),('tasks.json',tasks),
                          ('harness.c',harness),('form.json',encoded(template))):
            member(archive,name,data)
        for p, entry in sorted(files.items()):
            file=src/p
            is_link=entry['mode']=='120000'
            require(is_link==file.is_symlink(), 'Source type differs')
            data=os.fsencode(os.readlink(file)) if is_link else file.read_bytes()
            if is_link:
                require(file.resolve().is_relative_to(src), 'Source link outside the repository')
            require(digest(data)==entry['sha256'], 'Source bytes differ: '+p)
            member(archive,'source/'+p,data,int(entry['mode'],8))
    with zipfile.ZipFile(path) as archive:
        expected={'source/'+p for p in files} | {'审查说明.md','form.json','packet.json','tasks.json','harness.c'}
        require(set(archive.namelist())==expected and len(archive.namelist())==len(expected) and archive.testzip() is None,
                'Unexpected review material')
        require(all(digest(archive.read('source/'+p))==v['sha256'] for p,v in files.items()),'Archived sources changed')
    summary={'packet_id':version,'archive_sha256':digest(path.read_bytes()),'source_entries':len(files),
             'task_count':len(template['tasks']),'contains_evaluator_observations':False,'completed_human_reviews':0}
    (output/'export.json').write_bytes(encoded(summary))
    return summary


def checked_form(raw, archive, packet_id, items):
    value=parse_json(raw)
    require(value['packet_id']==packet_id and value['independent_before_viewing_other_reviews_and_labels'] is True,
            'Packet or independence declaration missing')
    require(isinstance(value['reviewer_id'],str) and bool(value['reviewer_id'].strip()),'Reviewer ID missing')
    require(isinstance(value['tasks'],list) and len(value['tasks'])==len(items)
            and {r['id'] for r in value['tasks']}==set(items),'Omitted or duplicated review task')
    for row in value['tasks']:
        require(row['judgment'] in ('true','false','unknown') and (row['conditions_sufficient'] is None or type(row['conditions_sufficient']) is bool)
                and isinstance(row['reason'],str) and row['reason'].strip(),'Unfinished review: '+row['id'])
        groups=row['evidence_sets']
        require(isinstance(groups,list) and (row['judgment']=='unknown' or (groups and row['conditions_sufficient'] is True)),
                'Definite judgment requires adequate conditions and evidence')
        for group in groups:
            require(isinstance(group,list) and bool(group),'Empty sufficient-evidence group')
            for ref in group:
                p=ref['path']
                require(isinstance(p,str) and p and not p.startswith('/') and all(s not in ('','.','..') for s in p.split('/')),
                        'Unbound source reference')
                entry='harness.c' if p=='@harness.c' else 'source/'+p
                info=archive.getinfo(entry)
                require((info.external_attr >> 16) & 0o170000 == 0o100000,'Evidence must refer to a regular file')
                lines=archive.read(info).decode('utf-8').splitlines()
                start,end=ref['start_line'],ref['end_line']
                require(type(start) is int and type(end) is int and 1<=start<=end<=len(lines)
                        and '\n'.join(lines[start-1:end])==ref['quote'] and ref['quote'].strip(),'Source quote mismatch: '+p)
    return value


def compare(packet, first, second, output):
    exported=parse_json((packet.parent/'export.json').read_bytes())
    require(digest(packet.read_bytes())==exported['archive_sha256'],'Distributed archive differs')
    data=[p.read_bytes() for p in (first,second)]
    with zipfile.ZipFile(packet) as archive:
        public=parse_json(archive.read('packet.json'))
        items=[t['id'] for t in parse_json(archive.read('tasks.json'))['cases']]
        require(object_digest(public)==exported['packet_id'],'Different review packet')
        a,b=[checked_form(raw,archive,exported['packet_id'],items) for raw in data]
    require(a['reviewer_id'].strip().casefold()!=b['reviewer_id'].strip().casefold(),'Distinct reviewers required')
    left,right=[{r['id']:r for r in v['tasks']} for v in (a,b)]
    rows=[]
    for item in items:
        x,y=left[item],right[item]
        rows.append({'id':item,'judgments':[x['judgment'],y['judgment']],'label_agreement':x['judgment']==y['judgment'],
                     'scope_agreement':x['conditions_sufficient'] is y['conditions_sufficient'],
                     'both_definite':all(r['judgment']!='unknown' for r in (x,y))})
    cells=Counter(tuple(r['judgments']) for r in rows)
    result={'packet_id':exported['packet_id'],'original_form_sha256':[digest(d) for d in data],'rows':rows,
            'joint_counts':[{'first':x,'second':y,'count':n} for (x,y),n in sorted(cells.items())],
            'agreement_including_unknown':sum(r['label_agreement'] for r in rows)/len(rows),
            'both_definite':sum(r['both_definite'] for r in rows),'reference_evidence_adjudication':'pending',
            'human_identity_and_blinding':'self_declared','formal_score':'not_computed'}
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    for i,raw in enumerate(data,1):
        p=output/f'original-{i}.json'
        with os.fdopen(os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),'wb') as f:
            f.write(raw)
    (output/'agreement.json').write_bytes(encoded(result))
    return result


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest='action',required=True)
    export=sub.add_parser('pack')
    export.add_argument('--frozen',type=Path,required=True)
    export.add_argument('--spec-sha256',required=True)
    review=sub.add_parser('compare')
    for arg in ('packet','first','second'):
        review.add_argument('--'+arg,type=Path,required=True)
    for command in (export,review):
        command.add_argument('--output',type=Path,required=True)
    args=cli.parse_args()
    result=pack(args.frozen,args.spec_sha256,args.output) if args.action=='pack' else compare(args.packet,args.first,args.second,args.output)
    print(json.dumps({k:v for k,v in result.items() if k not in ('rows','joint_counts')},ensure_ascii=False))
