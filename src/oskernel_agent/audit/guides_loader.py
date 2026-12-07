"""Version-pinned loader for Sashiko-style markdown audit guides.

Every guide file under `guides/` is hashed (SHA-256) and recorded in experiment
proposals and delivered audit reports so rubric versions are 100% reproducible
and cannot drift silently across runs.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

GUIDES_DIR = Path(__file__).resolve().parent / "guides"

GUIDE_FILES: dict[str, str] = {
    "taxonomy": "taxonomy_guide.md",
    "baseline": "baseline_knowledge.md",
    "false_positive": "false_positive_guide.md",
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_guides(guides_dir: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load all pinned markdown guides with exact SHA-256 digests."""
    base = Path(guides_dir) if guides_dir is not None else GUIDES_DIR
    loaded: dict[str, dict[str, Any]] = {}
    for key, filename in GUIDE_FILES.items():
        path = (base / filename).resolve()
        raw = path.read_bytes()
        text = raw.decode("utf-8")
        loaded[key] = {
            "key": key,
            "filename": filename,
            "path": str(path),
            "sha256": _sha256_bytes(raw),
            "chars": len(text),
            "text": text,
        }
    return loaded


def guides_manifest(guides: dict[str, dict[str, Any]] | None = None) -> dict[str, str]:
    """Return `{guide_key: sha256}` manifest for freezing and provenance."""
    g = guides if guides is not None else load_guides()
    return {k: v["sha256"] for k, v in sorted(g.items())}


def render_guides_for_prompt(
    *,
    include_taxonomy: bool = True,
    include_baseline: bool = True,
    include_false_positive: bool = True,
    guides: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Assemble selected Sashiko-style reference markdown blocks for LLM prompts."""
    g = guides if guides is not None else load_guides()
    sections: list[str] = []
    if include_taxonomy and "taxonomy" in g:
        sections.append(
            f"<!-- guide:taxonomy sha256={g['taxonomy']['sha256'][:12]} -->\n"
            + g["taxonomy"]["text"].strip()
        )
    if include_baseline and "baseline" in g:
        sections.append(
            f"<!-- guide:baseline sha256={g['baseline']['sha256'][:12]} -->\n"
            + g["baseline"]["text"].strip()
        )
    if include_false_positive and "false_positive" in g:
        sections.append(
            f"<!-- guide:false_positive sha256={g['false_positive']['sha256'][:12]} -->\n"
            + g["false_positive"]["text"].strip()
        )
    return "\n\n---\n\n".join(sections)
