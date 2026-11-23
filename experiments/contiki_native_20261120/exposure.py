"""Check named, byte-verified historical samples and record known shared ancestry."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from oskernel_agent.analysis.execution_evidence import parse_json


def file_sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit(history, freertos, acceptance, current):
    aliases = re.compile(rb"\b(?:contiki(?:-ng|-os)?|cooja)\b", re.I)
    protocols = sorted(set(history.glob("description_*/**/*protocol.json")))
    if not protocols:
        raise ValueError("historical protocols missing")
    records = {}
    for path in protocols:
        records[str(path.relative_to(history))] = {
            "sha256": file_sha(path), "named_candidate": bool(aliases.search(path.read_bytes()))}

    old = []
    for lab, names in (("description_interface_witness", ("mynewt", "riot", "rtthread")),
                       ("description_responsibility_budget", ("ChibiOS", "nuttx", "threadx"))):
        for name in names:
            manifest = history / lab / (name + "-manifest.json")
            data = parse_json(manifest.read_bytes())
            files = {r["path"]: r["sha256"] for r in data["files"]}
            if len(files) != len(data["files"]):
                raise ValueError("duplicate historical source path")
            root = Path(data.get("source_root", manifest.parent / "sources" / name))
            old.append((data["repo"], manifest, root, files))
    acquisition = freertos / "acquisition.json"
    old.append(("FreeRTOS/FreeRTOS-Kernel", acquisition, freertos / "FreeRTOS-Kernel",
                parse_json(acquisition.read_bytes())["source_files"]))
    manifest = acceptance / "source-before-resume.json"
    old.append(("SC7 T202510486995194", manifest, Path(parse_json((acceptance / "spec.json").read_bytes())["repo"]),
                parse_json(manifest.read_bytes())))

    current_hashes = {}
    for path, sha in current.items():
        current_hashes.setdefault(sha, []).append(path)
    samples = []
    for name, roster, root, files in old:
        matches, mentions = [], []
        for relative, expected in files.items():
            data = (root / relative).read_bytes()
            observed = hashlib.sha256(data).hexdigest()
            if observed != expected:
                raise ValueError("changed historical source: " + str(root / relative))
            if observed in current_hashes:
                matches.append({"prior": relative, "candidate": current_hashes[observed]})
            if aliases.search(data) or aliases.search(relative.encode()):
                mentions.append(relative)
        samples.append({"repo": name, "manifest": str(roster), "sha256": file_sha(roster),
                        "files_checked": len(files), "identical_to_compiler_inputs": matches,
                        "candidate_name_mentions": mentions})

    nuttx = history / "description_responsibility_budget"
    license_path = nuttx / "sources/nuttx/LICENSE"
    license_text = license_path.read_text()
    shared = re.search(r"((?:(?:net/|include/)[^\n]+\n)+)=+\n[^=]*?Parts of this file derive from Contiki:", license_text)
    if not shared:
        raise ValueError("known upstream derivation could not be located")
    paths = shared.group(1).splitlines()
    nuttx_paths = {f["path"] for f in parse_json((nuttx / "nuttx-manifest.json").read_bytes())["files"]}
    return {"protocols": records, "sampled_repositories": samples,
            "compiler_inputs_compared": current, "nuttx_attribution": {
                "license": str(license_path), "sha256": file_sha(license_path), "paths": paths,
                "present_in_nuttx_sample": sorted(set(paths) & nuttx_paths),
                "candidate_network_implementations_compiled": sorted(p for p in current if p.startswith("os/net/"))},
            "scope": "Named protocols and byte-identical complete files in the recorded samples. Partial copies, unrecorded work and model pretraining are unresolved."}
