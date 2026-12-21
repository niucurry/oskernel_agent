"""Human-readable results. Only the Bailian answer and executable observations can score."""
from __future__ import annotations

from collections import Counter
from html import escape as h
from pathlib import Path

from oskernel_agent.evaluation.judging.audit import STATUS,COMMENTS,MODEL,freeze
from oskernel_agent.evaluation.judging.ballots import JUDGES
from oskernel_agent.evaluation.judging.evidence import write
from oskernel_agent.evaluation.provenance import fingerprint

NAMES={"kairix":"Kairix","sc7":"SC7","mossos":"MossOS","programs":"81 个小程序"}
ROLES={"core":"基础功能","extension":"扩展功能","mechanism":"增强机制"}
AUDITORS={"codex":"GPT","antigravity":"Gemini"}
REASONS={"invalid":"模型返回的代码编号无效","no_entry":"没有找到足够的入口代码","derived":"由其他项目推算","excluded":"不适用"}
OUTCOMES={"pass":"正确通过","found":"发现问题","miss":"误判正常","false_alarm":"误报问题","unknown":"无法确定"}
STATES={"supported":"有证据","contradicted":"有反证","unknown":"不确定"}
STYLE=(Path(__file__).parent/"report.css").read_text(encoding="utf-8")


def score(row):
    if row["status"]=="unknown":
        return "unknown"
    if row["status"] not in ("implemented","partial","missing"):
        raise ValueError("对照题判定无效")
    accepted=row["status"]=="implemented"
    if row["runtime_pass"]:
        return "pass" if accepted else "false_alarm"
    return "miss" if accepted else "found"


def results(primary):
    """Pure scoring. No reviewer opinions, substitutions or implicit denominators."""
    programs=primary["programs"]["rows"]
    if any(v["model"]!=MODEL for v in primary.values()):
        raise ValueError("主实验模型不符")
    def table(rows):
        answers=list(rows)
        if any((r['expected']==r['observed'])!=r['runtime_pass'] for r in answers):
            raise ValueError("运行结果不一致")
        return {"n":len(answers),**{s:dict(Counter(score(r) for r in answers if r["runtime_pass"]==ok))
            for s,ok in (("normal",True),("abnormal",False))}}
    def by(field):
        return {level:table(r for r in programs.values() if r[field]==level)
                for level in sorted({r[field] for r in programs.values()})}
    ownership={owner:dict(Counter("credited" if r['credit']=="credited" else "not_credited"
            for r in programs.values() if r['owner']==owner)) for owner in ("project","third_party")}
    return dict(model=MODEL,primary_digests={k:fingerprint(v) for k,v in primary.items()},
          replies={k:v["requests"] for k,v in primary.items()},
          programs=dict(total=table(programs.values()),groups=by("dataset"),difficulty=by("level"),
                 observations=sum(r["observations"] for r in programs.values()),
                 ownership=ownership,library=table(r for r in programs.values() if r["family"]=="library"),
                 found=[k for k,r in programs.items() if score(r)=="found"],
                 wrong=[k for k,r in programs.items() if score(r) in ("miss","false_alarm")]),
          kernels={name:{k:entry[k] for k in ("origin","counts","gaps","merits","skipped")}
                   for name,entry in primary.items() if name!="programs"})


def opinion_of(review,uid):
    if uid in review.get("missing",()):
        return "pending"
    note=review["notes"][uid]
    return note["opinion"] if note else "invalid"


def audit_summary(audits,tasks):
    out={}
    for name,p in audits.items():
        active=[j for j in JUDGES if j in p.get("reviews",{})]
        if p['purpose']!="audit-only" or not active or not set(p["reviews"])<=set(JUDGES) or p["tasks_sha256"]!=fingerprint(tasks[name]):
            raise ValueError("审核意见没有绑定原答卷")
        ids={t["uid"] for t in tasks[name]}
        group={"questions":len(ids),"digest":fingerprint(p),"judges":{}}
        pairs=Counter()
        for judge in active:
            a=p["reviews"][judge]
            if a["model"]!=JUDGES[judge] or set(a["notes"])!=ids or not set(a.get("missing",()))<=ids:
                raise ValueError("审核者或题号不一致")
            missing_batches=sum(1 for r in a["records"] if r.get("missing"))
            entry=dict(model=a["model"],batches=len(a["records"]),
                    invalid_batches=sum(1 for r in a["records"] if r.get("invalid")),
                    opinions=dict(Counter(opinion_of(a,uid) for uid in ids)))
            if missing_batches:
                entry["missing_batches"]=missing_batches
                entry["missing_items"]=sorted(a.get("missing",()))
            group['judges'][judge]=entry
        for uid in ids:
            pair=[opinion_of(p["reviews"][j],uid) for j in active]
            pairs["/".join(pair)]+=1
        out[name]=dict(group,complete=all("missing_batches" not in v for v in group["judges"].values()) and len(active)==len(JUDGES),pairs=dict(pairs))
    return out


def header(title):
    return f'<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{h(title)}</title><style>{STYLE}</style></head><body><main>'


def outcome_row(key,c):
    return f'<tr><th>{h(key)}</th><td>{c.get("implemented",0)}</td><td>{c.get("partial",0)}</td><td>{c.get("missing",0)}</td><td>{c.get("unknown",0)}</td></tr>'


def table_head(label):
    return f'<div class="scroll"><table><thead><tr><th>{label}</th><th>有实现证据</th><th>部分实现</th><th>明确缺失</th><th>无法确定</th></tr></thead><tbody>'


def table_end():
    return '</tbody></table></div>'


def verdict(review,key,judge):
    title=AUDITORS[judge]
    if key in review.get("missing",()):
        return f'<article><b>{title}</b>　待补审（该批次尚未离线取回）</article>'
    note=review["notes"][key]
    if not note:
        return f'<article><b>{title}</b>　格式无效，未采信</article>'
    cite="".join(f'<small>{h(l["ref"])}</small><pre>{h(l["code"])}</pre>' for l in note["citations"])
    return f'<article><b>{title}　{COMMENTS[note["opinion"]]}</b><p>{h(note["reason"])}</p>{cite}</article>'


def question_detail(key,row,task,audit):
    if not task:
        return ""
    a=task["answer"]
    body=[f'<p><b>要求</b>　{h(a["目标"])}</p>']
    if "runtime_pass" in row:
        body.append('<p><b>实际运行</b>　'+("符合预期" if row["runtime_pass"] else "与预期不同")+'。本题只计一次，以下是各次运行的对比。</p>')
        body.append('<div class="scroll"><table><thead><tr><th>第几次</th><th>预期</th><th>实际</th></tr></thead><tbody>')
        for n,(x,y) in enumerate(zip(row["expected"],row["observed"],strict=True),1):
            body.append(f'<tr><th>{n}</th><td>{h(str(x))}</td><td>{h(str(y))}</td></tr>')
        body.append(table_end())
    body.append(f'<h3>DeepSeek 系统原判　{h(a["原判"])}</h3>')
    for c in a['理由']:
        body.append(f'<p><b>{h(c["要求"])}</b>　{STATES[c["结论"]]}<br>{h(c["说明"])}</p>')
    for m in a.get("申报亮点",[]):
        body.append(f'<p><b>申报亮点　{h(m["名称"])}</b>　{h(m["增量"])}</p>')
    body.append('<details><summary>查看答题时看到的源码</summary><pre>'+h(task["source"])+'</pre></details>')
    if audit:
        body.append('<h3>审核意见 <small>不参与计分</small></h3><section class="pair">')
        body.extend(verdict(audit['reviews'][j],key,j) for j in JUDGES if j in audit['reviews'])
        body.append('</section>')
    return "".join(body)


def detail_page(name,entry,tasks,audit):
    title=NAMES[name]
    parts=[header(title),'<a href="index.html">← 回到实验总览</a>',f'<h1>{title}的原始答卷</h1>',
           '<p>每条先显示百炼 DeepSeek 系统的结论。点开可看它引用的代码和两位审核者的意见。审核意见不影响原始结论。</p>']
    if name!="programs":
        parts.append(table_head("范围"))
        parts.extend(outcome_row(label,entry["counts"][role]) for role,label in ROLES.items())
        parts.append(table_end())
        parts.append('<p>参赛内核没有运行。无法确定的条目不能算作缺失。</p>')
        for gap in entry["gaps"]:
            parts.append(f'<p><a href="#{h(gap["id"])}">{h(gap["id"])}</a>　{h(gap["requirement"])}　{h(gap["severity"])} / {h(gap["difficulty"])}</p>')
        for merit in entry["merits"]:
            parts.append(f'<p>亮点候选　<a href="#{h(merit["base"])}">{h(merit["name"])}</a></p>')
    else:
        parts.append('<p>每个小程序有 5 次实际运行记录。点击题目可核对预期和实际结果。</p>')
    parts.append('<nav><label>筛选题目 <input id="filter" placeholder="输入题号、关键词或判定"></label><button id="review">只看有异议的题</button></nav>')
    materials={t['uid']:t for t in tasks}
    for key,row in entry["rows"].items():
        task=materials.get(key)
        badge=STATUS[row["status"]]
        if name=="programs":
            badge+="　"+OUTCOMES[score(row)]
        contested=audit and task and any((v["notes"][key] or {}).get("opinion")=="challenge" for v in audit["reviews"].values())
        flag="　有异议" if contested else ""
        parts.append(f'<details class="question" id="{h(key)}" data-flag="{int(bool(contested))}"><summary><small>{h(key)}</small>　{h(row["name"])}　<strong>{badge}</strong>{flag}</summary>')
        if task:
            parts.append(question_detail(key,row,task,audit))
        else:
            parts.append('<p>'+REASONS[entry['skipped'][key]]+'，没有可单独审核的完整答卷。</p>')
        parts.append('</details>')
    parts.append("""<script>
const questions = [...document.querySelectorAll('.question')];
const field = document.getElementById('filter'), button = document.getElementById('review');
let challenge = false;
function show(){
  for (const q of questions) q.hidden = (challenge && q.dataset.flag !== '1') || !q.querySelector('summary').innerText.toLowerCase().includes(field.value.trim().toLowerCase());
}
field.oninput = show;
button.onclick = () => {challenge = !challenge; button.textContent = challenge ? '显示所有意见' : '只看有异议的题'; show();};
function navigate(){
  const item=document.getElementById(location.hash.slice(1));
  if(item && item.classList.contains('question')){item.hidden=false; item.open=true;item.scrollIntoView();}
}
window.addEventListener('hashchange', navigate); navigate();
</script></main></body></html>""")
    return "\n".join(parts)



def example(k,index,title,what,decision,judge,result):
    return f"""<article id="example-{index}" class="example">
        <p class="eyebrow">实例 {index} / 3</p><h2>{title}</h2>
        <section class="steps"><div><b>① 实际跑出来</b><p>{what}</p></div>
        <div><b>② DeepSeek 看代码</b><p>{decision}</p></div>
        <div><b>③ GPT 与 Gemini 审核</b><p>{judge}</p></div></section>
        <footer><strong>{result}</strong><a href="programs.html#{h(k)}">查看原题与审核意见 ↗</a></footer>
        </article>"""


def samples(programs,audit):
    """Illustrative cases are pinned to this study. Verify the claims used in the captions."""
    rows=programs["rows"]
    error="FS02-wrong_value-c"
    fixed="FS12-mem_fixed-c"
    uncertain="FS02-stub-c"
    if not (score(rows[error])=="miss" and rows[error]['expected'][0]==[1,112] and rows[error]['observed'][0]==[1,113]
        and score(rows[fixed])=="found" and rows[fixed]['observed']==["MemFree: 123 kB"]*5
        and score(rows[uncertain])=="unknown" and not rows[uncertain]['runtime_pass']):
        raise ValueError("示例与本轮数据不符")
    def comments(key):
        items=[]
        for j in JUDGES:
            if j not in audit['reviews']:
                continue
            op=opinion_of(audit['reviews'][j],key)
            label=" 待补审" if op=="pending" else (" "+COMMENTS[op] if op in COMMENTS else " 意见无效")
            items.append(AUDITORS[j]+label)
        return "。".join(items)+"。"
    return """<div class="examples">
        <div class="tabs" role="group" aria-label="切换讲解实例">
        <button data-story="1">读错了文件</button><button data-story="2">内存数字写死</button><button data-story="3">无法确定</button></div>"""+example(
            error,1,"程序读了旁边的文件，谁看出来了？",
            "第 1 次应该读到 <b>112</b>，实际却读到 <b>113</b>。程序先找到了文件编号，读取时又把编号加了 1。",
            "系统看到它先查编号、再读取，判断功能已实现。它漏掉了中间的 <code>+ 1</code>。",
            comments(error)+"审核意见不能改动前一步的答卷。","记为一次误判")+example(
            fixed,2,"换了五次输入，为什么每次都显示 123？",
            "测试依次要求显示 3、6、12、21、39 kB。程序五次都显示 <b>123 kB</b>。",
            "系统发现显示值被写死，判为部分实现。","两位审核者还检查了判断理由。"+comments(fixed),
            "记为发现问题，判断理由另看审核意见")+example(
            uncertain,3,"明明读不出数据，为什么不算检出？",
            "本来应该读出文件内容，程序却直接返回错误。",
            "两次阅读没有对两个步骤给出一致、明确的判定，系统最终答“无法确定”。",
            comments(uncertain)+"认可保留意见也不能算找出了问题。","记为一次无法确定")+"</div>"


def bar(title,counts,labels):
    total=sum(counts.values())
    bars=[]
    legend=[]
    for key,label in labels:
        n=counts.get(key,0)
        if n:
            bars.append(f'<i class="{key}" style="width:{n/total*100:.3f}%"></i>')
        legend.append(f'<span><em class="{key}"></em>{h(label)} <b>{n}</b></span>')
    return f'<article class="chart"><h3>{total} 个{h(title)}</h3><div class="bar" aria-hidden="true">{"".join(bars)}</div><div class="legend">{"".join(legend)}</div></article>'


def overview(metrics,primary,audits,stats):
    programs=metrics["programs"]
    counts=programs["total"]
    positive=counts["normal"]
    negative=counts["abnormal"]
    parts=[header("DeepSeek 看代码能发现多少问题"),
        """<header><p class="eyebrow">操作系统内核实验　/　2026.1</p>
        <h1>DeepSeek 看代码，能发现多少问题？</h1>
        <p>我们先用小程序检验它看得准不准，再让它读三份参赛内核。<br>
        百炼 DeepSeek V4.1 Flash 负责答题。GPT 和 Gemini 只能写审核意见，不能改答案。</p></header>""",
        samples(primary["programs"],audits["programs"]),
        '<h2>第一组　有运行结果的 81 个小程序</h2>',
        f'<p>每个程序运行 5 次，共 {programs["observations"]} 次。只要有一次结果不符，就放入有问题的一组。每个程序算一道题，DeepSeek 答题时看不到运行结果。</p>',
        bar("有问题的程序",negative,[("found","发现问题"),("miss","误判正常"),("unknown","无法确定")]),
        bar("符合预期的程序",positive,[("pass","正确通过"),("false_alarm","误报问题"),("unknown","无法确定")]),
        '<p>不知道也要记下来。只看答出来的题，会高估系统的能力。 <a href="programs.html">打开 81 份答卷 ↗</a></p>',
        '<details><summary>看不同难度和第三方库的表现</summary><div class="scroll"><table><thead><tr><th>取证难度</th><th>共计</th><th>发现问题</th><th>误判正常</th><th>无法确定</th></tr></thead><tbody>']
    for k,title in (("D1","直接看到固定值或拒绝操作"),("D2","核对函数中的条件或参数"),("D3","跟踪多个函数或文件")):
        cohort=programs['difficulty'][k]
        group=cohort["abnormal"]
        parts.append(f'<tr><th>{k}　{title}</th><td>{cohort["n"]}</td><td>{group.get("found",0)}</td><td>{group.get("miss",0)}</td><td>{group.get("unknown",0)}</td></tr>')
    lib=programs['library']
    owner=programs["ownership"]
    parts.append(table_end()+f'<p>难度按构造样例时所需的代码范围划分。第三方库参与功能评价，{lib["n"]} 个库读写样例中有 {lib["normal"].get("pass",0)} 个被认可。项目自己的额外机制获认可 {owner["project"].get("credited",0)}/3，库实现或转发误计 {owner["third_party"].get("credited",0)}/3。样本很少。</p></details>')
    parts.extend(['<h2>第二组　三份参赛内核</h2>',
        '<p>每个仓库按同样的 62 项基础要求读源码。没有启动参赛内核，所以表格写的是找到了什么证据，不能用于给内核打分或排名。</p>',table_head("仓库")])
    for key in ("kairix","sc7","mossos"):
        kr=metrics["kernels"][key]
        link=f'<a href="{key}.html">{NAMES[key]} ↗</a>'
        parts.append(outcome_row(NAMES[key],kr['counts']['core']).replace(NAMES[key],link,1))
    parts.extend([table_end(),
          '<section class="pair"><article><h3>SC7 的一个问题</h3><p>创建内存信息文件时，空闲内存被写成固定的 935008 kB。该处能显示数字，却不能反映当时的空闲量。</p><a href="sc7.html#FS12">查看原判 ↗</a></article>',
          '<article><h3>SC7 的一个亮点候选</h3><p>调度器会检查睡眠中的线程是否到期，到期后让它重新参加调度。项目代码里有相应的状态更新。</p><a href="sc7.html#SC05">查看原判 ↗</a></article></section>',
          '<p>Kairix 的 41 项“无法确定”中，有 11 项连入口都没找到。系统没有确认项目亮点。此前由其他模型独立发现的候选没有计入本轮。</p>',
          '<details><summary>审核范围和使用限制</summary><p>只送审有原始回答和对应源码的题目。系统未找到入口、从其他条目推算或缺少终轮答卷时，不让其他模型代答。审核者只看 DeepSeek 原判和所给代码，可能同时漏看问题。</p>'])
    active=[j for j in JUDGES if all(j in g['judges'] for g in stats.values())]
    pending_notes=[]
    if len(active)==len(JUDGES):
        parts.append('<div class="scroll"><table><thead><tr><th>范围</th><th>送审</th><th>GPT 有异议</th><th>Gemini 有异议</th><th>双方都有异议</th></tr></thead><tbody>')
        for k,g in stats.items():
            cells=[]
            for j in JUDGES:
                op=g['judges'][j]['opinions']
                c=str(op.get("challenge",0))
                if op.get("pending"):
                    c+=f'（另 {op["pending"]} 项待补审）'
                    pending_notes.append(f'{NAMES[k]}的 {AUDITORS[j]} 审核尚有 {op["pending"]} 项（{"、".join(g["judges"][j].get("missing_items",()))}）未离线取回')
                cells.append(c)
            parts.append(f'<tr><th>{NAMES[k]}</th><td>{g["questions"]}</td><td>{h(cells[0])}</td><td>{h(cells[1])}</td><td>{g["pairs"].get("challenge/challenge",0)}</td></tr>')
    else:
        j=active[0]
        parts.append(f'<div class="scroll"><table><thead><tr><th>范围</th><th>送审</th><th>{AUDITORS[j]} 同意原判</th><th>{AUDITORS[j]} 有异议</th><th>{AUDITORS[j]} 无法核实</th></tr></thead><tbody>')
        for k,g in stats.items():
            op=g['judges'][j]['opinions']
            parts.append(f'<tr><th>{NAMES[k]}</th><td>{g["questions"]}</td><td>{op.get("agree",0)}</td><td>{op.get("challenge",0)}</td><td>{op.get("unclear",0)}</td></tr>')
    parts.append(table_end())
    if pending_notes:
        parts.append('<p>注：'+"；".join(h(x) for x in pending_notes)+'。待补审项不改变百炼 DeepSeek 的主实验结论。</p>')
    parts.extend(['<p>异议可能针对结论，也可能只针对其中一句理由。审核者认可也不代表程序一定正确。78 个有状态程序和 3 个内存统计样例使用两种历史材料格式。</p></details>',
          '<footer><a href="primary-results.json">原始成绩 JSON</a><a href="audit-results.json">审核统计 JSON</a></footer>',
          """<script>
function selectExample(n){
  for(const item of document.querySelectorAll('.example')) item.hidden = item.id !== 'example-'+n;
  for(const b of document.querySelectorAll('[data-story]')) b.setAttribute('aria-pressed',String(b.dataset.story===n));
}
for(const b of document.querySelectorAll('[data-story]')) b.onclick=()=>selectExample(b.dataset.story);
selectExample('1');
</script></main></body></html>"""])
    return "\n".join(parts)


def deliver(root,primary,audits,tasks,out=None):
    metrics=results(primary)
    stats=audit_summary(audits,tasks)
    root=Path(root)
    freeze(root/"primary-results.json",metrics)
    write(root/"audit-results.json",stats)
    for name in primary:
        page=detail_page(name,primary[name],tasks[name],audits[name])
        (root/(name+".html")).write_text(page,encoding="utf-8")
    (root/"index.html").write_text(overview(metrics,primary,audits,stats),encoding="utf-8")
    if out:
        write(out,dict(primary=metrics,audit=stats))
    print("报告",root/"index.html", "原始成绩摘要",fingerprint(metrics))

