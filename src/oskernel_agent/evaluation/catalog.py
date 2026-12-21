"""Generate the readable requirements and citations from the executable profile."""

from __future__ import annotations

from .standard import load_profile

ROLES = {"core": "基础", "extension": "兼容扩展", "mechanism": "工程机制"}
SCOPES = {
    "each": "本阶段各目标",
    "rv-pair": "RISC-V 虚实配对",
    "la-pair": "LoongArch 虚实配对",
    "common": "工程记录",
}


def render_catalog():
    standard = load_profile("kernel")
    info = standard.info

    def links(keys):
        return "、".join(f"[{key}][{key}]" for key in keys)

    rows = [
        "# 2026 年操作系统设计赛内核实现赛道评判标准",
        "",
        f"版本 `{info['id']}`，资料核对日期 {info['verified']}。此表直接从[可执行标准](../../src/oskernel_agent/evaluation/standards/2026/)生成。",
        "",
        "## 使用方法",
        "",
        "1. 以评审说明第 2 页第四节列出的十个能力域组织证据。赛规给出目标，表中的接口选择、拆分、归一化公式和验证方法由研究者制定。文中的“核心”指本研究选取的基础检查。",
        "2. 每行两项源码检查共用该行依据，分别在实现路径上取证。验收目标描述还应核对的行为。规则命中只说明找到了这两步，不能单独证明通过运行验收。运行项需要外部记录。",
        "3. POSIX.1-2024 用作可移植接口契约。涉及原始系统调用和 Linux 扩展时采用 Linux ABI 与 man-pages。体系结构和设备专用条目使用相应架构或设备规范。Linux 内核文档和工具示例只提供可选实现或测量方法，不限定数据结构、函数名、调度器或驱动。",
        "4. 源码检查分为基础、兼容扩展和工程机制。符合常规接口的扩展独立展示。工程机制只在满足关联基础项、能证明增量来自项目代码时列为亮点候选。没有性能对照时不声明加速。",
        "",
        "## 计量和证据规则",
        "",
    ]
    for p in info["policies"]:
        rows.append(f"- **{p['name']}**　{p['criterion']} {links(p['refs'])}")
    rows += [
        "",
        "初赛目标为 QEMU RISC-V64 和 QEMU LoongArch64。决赛还需 VisionFive 2 和 2K1000LA 两块开发板。技术方案第 3 至 4 页的测例占比用于比赛阶段计分，不能套用到源码条目覆盖率。两份文件未规定十个能力域的固定分数权重。 "
        + links(["R2", "T3", "T4", "T7"]),
    ]
    for key, area in info["areas"].items():
        rows += [
            "",
            f"## {key}　{area['name']}",
            "",
            f"评审说明 {area['section']}。{links(area['refs'])}",
            "",
        ]
        items = [i for i in standard.items if i.area == key]
        if items:
            rows += ["| 编号与性质 | 两项源码检查 | 语义及验收目标 | 依据 |", "|---|---|---|---|"]
            for item in sorted(items, key=lambda i: (bool(i.base), i.id)):
                role = ROLES[item.role] + (" · 关联 " + item.base if item.base else "")
                checks = "<br>".join(f"{n}. {c.requirement}" for n, c in enumerate(item.checks, 1))
                rows.append(
                    f"| **{item.id} {item.name}**<br>{role} | {checks} | {item.criterion} | {links(item.refs)} |"
                )
            rows += [""]
        for t in info["observations"]:
            if t["area"] != key:
                continue
            requires = (
                " 前提为同平台的 " + "、".join(t["requires"]) + " 均有通过记录。"
                if t["requires"]
                else ""
            )
            rows.append(
                f"- **{t['id']} {t['name']}**（{SCOPES[t['scope']]}）　{t['criterion']}{requires} {links(t['refs'])}"
            )
    rows += [
        "",
        "## 出处与具体章节",
        "",
        "赛规链接定位至原始 PDF 对应页，R 表示评审准则说明，T 表示技术方案。引用的标准页及手册可点开查阅。网页会更新，赛规原件摘要附在表后。",
        "",
        "| 标识 | 文档类型与版本 | 文档 | 位置 |",
        "|---|---|---|---|",
    ]
    for k, v in info["sources"].items():
        rows.append(f"| [{k}][{k}] | {v['kind']} | {v['title']} | {v['section']} |")
    rows += [
        "",
        f"- 评审说明 SHA-256 `{info['sources']['R2']['sha256']}`",
        f"- 技术方案 SHA-256 `{info['sources']['T3']['sha256']}`",
        f"- 评判标准 SHA-256 `{info['sha256']}`",
        "",
    ]
    rows.extend(f"[{k}]: {v['url']}" for k, v in info["sources"].items())
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    print(render_catalog(), end="")
