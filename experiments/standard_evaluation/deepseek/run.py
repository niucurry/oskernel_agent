"""Main results are frozen before running any post-hoc auditor."""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from oskernel_agent.evaluation.judging.audit import MODEL,audit,card,freeze,is_complete,validated,kernel_cards
from oskernel_agent.evaluation.judging.ballots import JUDGES
from oskernel_agent.evaluation.judging.evidence import read
from oskernel_agent.evaluation.provenance import fingerprint
from report import deliver,results as score_primary

ROOT=Path("data/output/kernel_deepseek")
STUDY=Path("data/output/kernel_study")
NAMES=("programs","kairix","sc7","mossos")


def counts(rows):
    return dict(Counter(r['status'] for r in rows))


def evaluation(row):
    return dict(item=row['id'],name=row["name"],status=row['status'],role=row['role'],
                reviewed=row.get("reviewed",False),credit=row.get("merit"))


def origin(report):
    m=report["method"]
    return dict(decision=report["provenance"]["decision_sha256"],source=report["source"]["tree_sha256"],
                model=m['model'],standard=report["standard"]["sha256"],channel=m["channel"],
                format=m.get("packet_format","flat"),requests=m["requests"],
                returned=m["returned_models"],replies=fingerprint(m['response_sha256']))


def programs(study):
    tasks=[]
    rows={}
    for case in ("stateful","controls"):
        folder=study/case
        observed=read(folder/"measurements.json")
        online=read(folder/"online.json")
        if online!=read(folder/"replay.json"):
            raise ValueError("已存答卷的离线重放不符")
        for sample in observed["rows"]:
            if case=="controls" and sample["item"]!="FS12":
                continue
            key,code=sample["key"],sample["item"]
            path=folder/key
            report,sources=validated(path/"model")
            audit_info=origin(report)
            raw=json.dumps(read(path/'program.json'),sort_keys=True).encode()
            if (hashlib.sha256(raw).hexdigest()!=sample["fixture_sha256"]
                or sample["tree"]!=audit_info["source"] or observed["standard"]!=audit_info["standard"]
                or online[key]!=audit_info["decision"]):
                raise ValueError("样本与运行记录未对齐 "+key)
            item=next(i for i in report["items"] if i["id"]==code)
            if key in rows:
                raise ValueError("程序重复")
            rows[key]=dict(evaluation(item),family=sample["family"],dataset=case,origin=audit_info,
                level=sample["difficulty"],owner=sample["owner"],observations=len(sample["observed"]),
                runtime_pass=sample["observed"]==sample["expected"],
                expected=sample['expected'],observed=sample["observed"])
            tasks.append(card(report,item,sources[code],key))
    # No family names, expected outputs or runtime labels in the prompt.
    tasks.sort(key=lambda t:fingerprint(t["uid"]))
    return dict(model=MODEL,rows=rows,requests=sum(v['origin']['requests'] for v in rows.values())),tasks


def kernel(root,study,name):
    folder=root/name if name=="kairix" else study/"final"/"semantic"/name
    r,sources=validated(folder)
    if name!="kairix":
        replay=read(study/"delivery"/"replay"/name/"evaluation.json")
        if replay["provenance"]["decision_sha256"]!=r["provenance"]["decision_sha256"]:
            raise ValueError("历史重放不一致")
    tasks,skipped=kernel_cards(r,sources)
    rows={i["id"]:evaluation(i) for i in r["items"]}
    return dict(model=MODEL,rows=rows,origin=origin(r),requests=r["method"]["requests"],
                counts={role:counts(i for i in r['items'] if i['role']==role) for role in ("core","extension","mechanism")},
                skipped=skipped,merits=[dict(id=m["id"],name=m["name"],base=m["base"]) for m in r['merits']],
                gaps=r["validation"]["gaps"]),tasks


def results(root,study,name):
    answers,tasks=programs(study) if name=="programs" else kernel(root,study,name)
    directory=root/"answers"/name
    freeze(directory/"answers.json",answers)
    freeze(directory/"tasks.json",tasks)
    return answers,tasks


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step",choices=["freeze","audit","report"])
    parser.add_argument("--root",type=Path,default=ROOT)
    parser.add_argument("--study",type=Path,default=STUDY)
    parser.add_argument("--online",action="store_true",help="仅发给审核者，不运行主实验")
    parser.add_argument("--judge",choices=tuple(JUDGES))
    parser.add_argument("--workers",type=int,choices=range(1,5),default=1)
    parser.add_argument("--agy",default="agy")
    parser.add_argument("--out",type=Path)
    args=parser.parse_args()
    if args.online and args.step!="audit":
        parser.error("只允许在审核阶段联网调用审核模型")
    if args.judge and args.step=="freeze":
        parser.error("冻结主实验阶段不使用审核模型")
    primary={}
    tasks={}
    for name in NAMES:
        primary[name],tasks[name]=results(args.root,args.study,name)
    freeze(args.root/"primary.json",dict(version="bailian-1",model=MODEL,
           results={k:fingerprint(r) for k,r in primary.items()},
           materials={k:fingerprint(v) for k,v in tasks.items()}))
    # Immutable grades can be inspected before any judge is available.
    freeze(args.root/"primary-results.json",score_primary(primary))
    print("Bailian",MODEL,sum(v["requests"] for v in primary.values()),"API replies",
          {k:len(v) for k,v in tasks.items()},"audit tasks",flush=True)
    if args.step=="freeze":
        return
    judges=(args.judge,) if args.judge else tuple(JUDGES)
    allow_partial=(args.step=="report" and not args.online)
    audits={}
    for name in NAMES:
        directory=args.root/"audit"/name
        notes=audit(tasks[name],directory,online=args.online,workers=args.workers,
                    agy=args.agy,judges=judges,allow_partial=allow_partial)
        if is_complete(notes):
            freeze(directory/"comments.json",notes)
        audits[name]=notes
    if args.step=="report":
        deliver(args.root,primary,audits,tasks,args.out)


if __name__=="__main__":
    main()

