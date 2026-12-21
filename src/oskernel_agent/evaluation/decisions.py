"""Shared evidence construction and project attribution."""

from __future__ import annotations
import re
from dataclasses import asdict
from .source import Block, Sources, Source
from .standard import Check


def _proof(block: Block, match: re.Match, sources: Sources) -> Source:
    return sources.span(block.path, block.line_at(match.start()), block.line_at(match.end() - 1))


def _result(check: Check, verdict: str, reason: str, proof=(), chain=()) -> dict:
    return {
        "id": check.id,
        "requirement": check.requirement,
        "verdict": verdict,
        "reason": reason,
        "evidence": [asdict(x) for x in dict.fromkeys(proof)],
        "route": [asdict(x) for x in dict.fromkeys(chain)],
    }


def attribution(evidence: list[dict], sources: Sources) -> str:
    """Only the substantive evidence can earn a merit. A forwarding call is insufficient."""
    verified = [sources.contribution(x) for x in evidence]
    if any(origin == "third_party" for origin, _ in verified):
        return "dependency"
    if not evidence or any(origin != "project" for origin, _ in verified):
        return "unverified"
    code = "\n".join(text for _, text in verified)
    if not re.search(
        r"\b(?:if|match|while|for|switch)\b|(?:->|\.)\w+\s*=(?!=)|"
        r"\b(?:insert|push|fetch_add)\s*\(|\w+\s*[/+*]\s*\d+",
        code,
    ):
        return "unverified"
    return "credited"
