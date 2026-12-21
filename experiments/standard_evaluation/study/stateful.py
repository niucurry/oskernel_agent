"""Supplementary contrast. Replace arithmetic stand-ins with stateful backends."""

from __future__ import annotations

TABLE = (0, 12, 8, 11, 3, 14, 5, 4, 10, 1, 6, 7, 13, 2, 9, 15)


def files_io(lang, op, files):
    rust = lang == "rust"
    name = "main.rs" if rust else "main.c"
    table = ",".join(map(str, TABLE))
    body = (
        f"let fd_table:[i32;16]=[{table}];\nreturn fd_table[fd as usize];"
        if rust
        else f"int fd_table[16]={{{table}}};\nreturn fd_table[fd];"
    )
    files[name] = files[name].replace("return fd*7;", body)
    if rust:
        files[name] = (
            "static FILES:[std::sync::atomic::AtomicI32;16]=[const {std::sync::atomic::AtomicI32::new(0)};16];\n"
            + files[name]
        )
        load = "FILES[fd as usize].load(std::sync::atomic::Ordering::Relaxed)"
        store = "FILES[fd as usize].store(*buf,std::sync::atomic::Ordering::Relaxed);"
        files[name] = files[name].replace(
            "let mut buf = 11;",
            """for (i,f) in FILES.iter().enumerate() {
            f.store(100+i as i32,std::sync::atomic::Ordering::Relaxed);
        }
        let mut buf = 11;""",
        )
        if op == "FS03":
            files[name] = files[name].replace(
                "value,buf",
                "value,FILES[fdget(fd) as usize].load(std::sync::atomic::Ordering::Relaxed)",
            )
    else:
        files[name] = "int files[16];\n" + files[name]
        load = "files[fd]"
        store = "files[fd] = *buf;"
        files[name] = files[name].replace(
            "int buf=11;", "for(int j=0;j<16;j++){files[j]=100+j;}\nint buf=11;"
        )
        if op == "FS03":
            files[name] = files[name].replace("value,buf", "value,files[fdget(nums[i])]")
    for path in files:
        files[path] = (
            files[path]
            .replace("*buf = fd;", f"*buf = {load};")
            .replace("return fd + *buf;", f"{store}\nreturn 1;")
        )
    return [[1, 100 + TABLE[n]] if op == "FS02" else [1, 11] for n in (1, 2, 4, 7, 13)]


def queues(files):
    for path in files:
        text = files[path].replace(
            "int idle=1, count=0;",
            "int idle=1, count=0, current_task=0, run_queue[2], remote[2], remote_count=0;",
        )
        text = text.replace(
            "int pick_next(void){return count;}",
            "int pick_next(void){return count ? run_queue[--count] : -1;}",
        )
        text = text.replace("return next;", "current_task=next; return current_task;")
        text = text.replace("return idle;", "return count==0 && remote_count>0;")
        text = text.replace(
            "void steal_task(void){count++;}",
            "void steal_task(void){run_queue[count++]=remote[--remote_count];}",
        )
        text = text.replace(
            "    count=0;", "    count=!idle; run_queue[0]=1; remote_count=1; remote[0]=10+i;"
        )
        text = text.replace(
            'printf("%d\\n",scheduler());',
            'scheduler(); printf("%d %d\\n",current_task,remote_count);',
        )
        files[path] = text
    return ["10 0", "1 1", "12 0", "1 1", "14 0"]


def enrich(programs):
    for lang, (family, level, item, files, expected, owner) in programs:
        if item == "FS12":
            continue  # unchanged memory controls stay in the original sample only
        expected = queues(files) if item == "SC-A3" else files_io(lang, item, files)
        yield lang, (family, level, item, files, expected, owner)
