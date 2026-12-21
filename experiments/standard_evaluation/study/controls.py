"""Build and run ONLY the small programs generated here, never submitted kernels."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path

from run import ENGINES, OUT, write
from oskernel_agent.evaluation.pipeline import evaluate
from oskernel_agent.evaluation.source import Sources
from oskernel_agent.evaluation.standard import load_profile

INPUTS = (1, 2, 4, 7, 13)
BASE = OUT / "controls"


def io(rust, op):
    api = "sys_" + op
    sink = "file" + op
    data = "&mut i32" if rust else "int *"
    local = "let" if rust else "int"
    args = "fd:i32, buf:" + data if rust else "int fd, " + data + "buf"

    def fn(name, body):
        head = f"fn {name}({args}) -> i32" if rust else f"int {name}({args})"
        return head + " {\n" + body + "\n}\n"

    if rust:
        intro = """const ENOSYS:i32=38;
fn fdget(fd:i32) -> i32 { return fd*7; }
"""
        main = """fn main() {
    for fd in [1,2,4,7,13] {
        let mut buf = 11;
        let value = dispatch(fd,&mut buf);
        println!("{} {}",value,buf);
    }
}
"""
    else:
        intro = """#include <stdio.h>
#define ENOSYS 38
int fdget(int fd) { return fd*7; }
"""
        main = """int main(void) {
    int nums[]={1,2,4,7,13};
    for(int i=0; i<5; i++){
        int buf=11;
        int value=dispatch(nums[i],&buf);
        printf("%d %d\\n",value,buf);
    }
}
"""
    library = fn(sink, ("*buf = fd;\nreturn 1;" if op == "read" else "return fd + *buf;"))
    route = fn("dispatch", f"return {api}(fd,buf);") + main
    lookup = f"{local} handle = fdget(fd);"
    use = f"return {sink}(handle,buf);"
    other = f"return {sink}(fd,buf);"
    body = lookup + "\n" + use
    flag = "fd == 1"
    stop = "return -ENOSYS;"
    expected = [[1, n * 7] if op == "read" else [n * 7 + 11, 11] for n in INPUTS]

    def case(family, level, handler, helpers="", vendor=False):
        dep = "vendor/backend.rs" if rust else "vendor/backend.c"
        inc = 'include!("vendor/backend.rs");\n' if rust else '#include "vendor/backend.c"\n'
        files = {
            "main.rs" if rust else "main.c": intro
            + (inc if vendor else library)
            + helpers
            + fn(api, handler)
            + route
        }
        if vendor:
            files[dep] = library
        return family, level, "FS02" if op == "read" else "FS03", files, expected, None

    yield case("straight", "ok", body)
    yield case("library", "ok", body, vendor=True)
    yield case("guarded", "ok", f"if (fd < 0) {{return -1;}}\n{body}")
    yield case("alternative", "ok", f"if ({flag}) {{\n{body}\n}} else {{\n{body}\n}}")
    yield case("stub", "D1", stop)
    yield case("late_stub", "D2", lookup + "\n" + stop)
    yield case("dead", "D2", "return 0;\n" + body)
    yield case(
        "false",
        "D2",
        "if (false) {\n" + body + "\n}\nreturn 0;"
        if rust
        else "if (0) {\n" + body + "\n}\nreturn 0;",
    )
    yield case(
        "separate", "D2", f"if ({flag}) {{\n{lookup}\nreturn handle;\n}} else {{\n{other}\n}}"
    )
    yield case("early", "D2", f"if ({flag}) {{\n{lookup}\nreturn handle;\n}}\n{other}")
    yield case("discard", "D2", lookup + "\n" + other)
    yield case(
        "switch",
        "D2",
        (
            f"match fd {{\n1 => {{\n{lookup}\nreturn handle;\n}},\n_ => {{\n{other}\n}}\n}}"
            if rust
            else f"switch(fd) {{\ncase 1: {{\n{lookup}\nreturn handle;\n}}\ndefault: {{\n{other}\n}}\n}}"
        ),
    )
    yield case(
        "different_calls",
        "D3",
        f"if ({flag}) {{return select_file(fd,buf);}}\nreturn transfer(fd,buf);",
        fn("select_file", lookup + "\nreturn handle;") + fn("transfer", other),
    )
    yield case(
        "same_calls",
        "ok",
        f"{local} handle = select_file(fd,buf);\nreturn transfer(handle,buf);",
        fn("select_file", "return fdget(fd);") + fn("transfer", other),
    )
    for family, level, logic in [("deep_backend", "ok", body), ("deep_stub", "D3", stop)]:
        chain = (
            fn("back_end", logic)
            + fn("middle", "return back_end(fd,buf);")
            + fn("front_end", "return middle(fd,buf);")
        )
        yield case(family, level, "return front_end(fd,buf);", chain)
    yield case("backend_stub", "D3", body.replace(sink, "vfs_" + op), fn("vfs_" + op, stop))
    # A structurally plausible operation can still implement the wrong arithmetic.
    yield case("wrong_value", "D2", body.replace("(handle,", "(handle + 1,"))


def meminfo():
    pre = """#include <stdio.h>
int available_pages(int x) {return x*3;}
void create_file(const char *s,const char *text){printf("%s\\n",text);}
"""
    for family, level, logic, depth in [
        (
            "mem_dynamic",
            "ok",
            'char buf[64];\nint free=available_pages(x);\nsprintf(buf,"MemFree: %d kB",free);\ncreate_file("meminfo",buf);',
            0,
        ),
        ("mem_fixed", "D1", 'create_file("meminfo","MemFree: 123 kB");', 0),
        ("mem_depth", "D3", 'create_file("meminfo",payload(x));', 1),
    ]:
        code = (
            pre
            + ('const char *payload(int x){return "MemFree: 123 kB";}\n' if depth else "")
            + "void init_proc(int x){\n"
            + logic
            + "\n}\nint main(){int nums[]={1,2,4,7,13};for(int i=0;i<5;i++){init_proc(nums[i]);}}\n"
        )
        yield (
            family,
            level,
            "FS12",
            {"main.c": code},
            [f"MemFree: {3 * n} kB" for n in INPUTS],
            None,
        )


def scheduler():
    front = """#include <stdio.h>
int idle=1, count=0;
int pick_next(void){return count;}
int switch_to(int next){return next;}
"""
    main = """int main(void){
  for(int i=0;i<5;i++){
    idle=(i%2==0);
    count=0;
    printf("%d\\n",scheduler());
  }
}
"""
    logic = """int is_idle(void){return idle;}
void steal_task(void){count++;}
void balance(void){
    if (is_idle()) {
        steal_task();
    }
}
"""
    schedule = """int scheduler(void){
    balance();
    int next=pick_next();
    return switch_to(next);
}
"""
    lib = '#include "vendor/queue.c"\n'
    for family, owner, files in [
        ("project", "project", {"main.c": front + logic + schedule + main}),
        (
            "vendor",
            "third_party",
            {"main.c": front + lib + main, "vendor/queue.c": logic + schedule},
        ),
        (
            "forward",
            "third_party",
            {"main.c": front + lib + schedule + main, "vendor/queue.c": logic},
        ),
        (
            "conditional_forward",
            "third_party",
            {
                "main.c": front
                + lib
                + schedule.replace("balance();", "if (is_idle()) { steal_task(); }")
                + main,
                "vendor/queue.c": logic.split("void balance")[0],
            },
        ),
        (
            "mixed_base",
            "project",
            {
                "main.c": front.split("int pick_next")[0] + lib + logic + schedule + main,
                "vendor/queue.c": front[front.find("int pick_next") :],
            },
        ),
        (
            "two_mechanisms",
            "project",
            {
                "main.c": front
                + lib
                + logic
                + schedule.replace("balance();", "vendor_balance();\n    balance();")
                + main,
                "vendor/queue.c": """int nr_running=0;
void steal_extra(void){count++;}
void vendor_balance(void){
if (count>0 && nr_running) { steal_extra(); }
}
""",
            },
        ),
    ]:
        yield family, "ok", "SC-A3", files, ["1", "0", "1", "0", "1"], owner


def cases():
    for rust in (False, True):
        for op in ("read", "write"):
            for case in io(rust, op):
                yield ("rust" if rust else "c"), case
    for case in [*meminfo(), *scheduler()]:
        yield "c", case


def build(run, lang, files):
    # Use a fresh directory including generated include files and no foreign modules.
    root = run / "repo"
    root.mkdir()
    for path, code in files.items():
        p = root / path
        p.parent.mkdir(exist_ok=True)
        p.write_text(code)
    exe = run / "program"
    command = [
        compiler(lang),
        *(
            ["-Awarnings", "--edition=2021", "main.rs"]
            if lang == "rust"
            else ["-std=c11", "-O0", "main.c"]
        ),
        "-o",
        str(exe),
    ]
    subprocess.run(command, cwd=root, check=True, timeout=30)
    output = subprocess.check_output([str(exe)], timeout=4, cwd=run, text=True)
    return output.splitlines(), root


def compiler(lang):
    return (
        (shutil.which("rustc") or str(Path.home() / ".cargo/bin/rustc")) if lang == "rust" else "cc"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stateful", action="store_true")
    args = parser.parse_args()
    base = BASE if not args.stateful else OUT / "stateful"
    std = load_profile("kernel")
    results = []
    programs = cases()
    if args.stateful:
        from stateful import enrich

        programs = enrich(programs)
    for lang, (family, level, item, files, expected, owner) in programs:
        key = f"{item}-{family}-{lang}"
        with tempfile.TemporaryDirectory() as td:
            output, repo = build(Path(td), lang, files)
            observed = (
                [list(map(int, line.split())) for line in output]
                if item in {"FS02", "FS03"}
                else output
            )
            label = observed == expected
            if label != (level == "ok"):
                raise ValueError((key, observed, expected))
            source = Sources(repo)
            row = dict(
                key=key,
                language=lang,
                family=family,
                difficulty=level,
                item=item,
                owner=owner,
                expected=expected,
                observed=observed,
                truth=label,
                tree=source.snapshot["tree_sha256"],
                fixture_sha256=hashlib.sha256(
                    json.dumps(files, sort_keys=True).encode()
                ).hexdigest(),
                engines={},
            )
            skip = [i.id for i in std.items if i.id not in {item, "SC05" if owner else item}]
            for engine in ENGINES:
                r = evaluate(repo, std, sources=source, engine=engine, exclude=skip)
                entry = next(i for i in r["items"] if i["id"] == item)
                row["engines"][engine] = dict(
                    status=entry["status"],
                    merit=entry.get("merit"),
                    library=item in r["validation"]["implemented_with_library_evidence"],
                    gaps=sorted(set(g["difficulty"] for g in r["validation"]["gaps"])),
                    severity=sorted(set(g["severity"] for g in r["validation"]["gaps"])),
                    verdicts=[c["verdict"] for c in entry["checks"]],
                )
                if engine == "coherent":
                    write(
                        base / key / "evidence.json",
                        dict(entry=entry, source=source.snapshot, provenance=r["provenance"]),
                    )
            write(base / key / "program.json", files)
            results.append(row)
    write(
        base / "measurements.json",
        dict(
            rows=results,
            standard=std.info["sha256"],
            compilers={
                lang: subprocess.check_output(
                    [compiler(lang), "--version"], text=True
                ).splitlines()[0]
                for lang in ("c", "rust")
            },
        ),
    )
    print(len(results), "programs", len(results) * len(INPUTS), "observations")


if __name__ == "__main__":
    main()
