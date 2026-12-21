"""Pin the kernel build tree without userland sys_* shims. No build or submodule execution."""

from __future__ import annotations

import argparse
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path

REMOTE = "https://gitlab.eduxiji.net/educg-group-48535-3229427/T2026181239910993-776"
COMMIT = "fbe3ce550e622265babd347996f92b8abc9dc2fa"
SCOPE = ("os", "polyhal", "lwext4_rust", "patches")
ORIGINS = {
    "os/vendor": "third_party",
    "os/sunset": "third_party",
    "polyhal": "third_party",
    "lwext4_rust": "third_party",
    "patches": "third_party",
    "os/src/devices": "unknown",
    "os/src/drivers": "unknown",
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("data/output/kernel_judge"))
    parser.add_argument("--fetch", action="store_true")
    args = parser.parse_args()
    path = args.root / "inputs/kairix"
    if not path.exists() and args.fetch:
        subprocess.run(
            [
                "git",
                "clone",
                "--no-checkout",
                "--filter=blob:none",
                "--no-tags",
                REMOTE + ".git",
                str(path),
            ],
            check=True,
        )

    def git(*argv, **kwargs):
        return subprocess.run(["git", "-C", str(path), *argv], check=True, **kwargs)

    git("cat-file", "-e", COMMIT + "^{commit}")
    dest = args.root / "snapshot/kairix"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise ValueError("已有快照，使用原目录继续或指定新的 --root")
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        tree = Path(tmp) / "kernel"
        with tempfile.TemporaryFile() as f:
            git("archive", "--format=tar", COMMIT, *SCOPE, stdout=f)
            f.seek(0)
            with tarfile.open(fileobj=f, mode="r:") as archive:
                for member in archive:
                    if member.isfile():
                        archive.extract(member, tree, filter="data")
        tree.rename(dest)
    for name, obj in [
        ("ownership", ORIGINS),
        (
            "source",
            dict(project="Kairix", remote=REMOTE, commit=COMMIT, scope=SCOPE, ownership=ORIGINS),
        ),
    ]:
        (dest.parent / (name + ".json")).write_text(json.dumps(obj, indent=2) + "\n")
    print(dest, COMMIT)


if __name__ == "__main__":
    main()
