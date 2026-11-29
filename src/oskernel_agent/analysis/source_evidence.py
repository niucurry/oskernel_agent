"""Shared host-checked source quote and span verification for reviews and assertions."""

from __future__ import annotations

import re
from pathlib import Path

from .read_coverage import check_requirements, source_functions

EVIDENCE_REF = re.compile(r"^(.+):(\d+)(?:-(\d+))?$")
_COMMENT_SUFFIXES = {".c", ".h", ".cc", ".cpp", ".hpp", ".rs"}


def _is_char_literal_start(raw: str, i: int) -> bool:
    """Distinguish a C/Rust char literal ('a', '\\n', '\\x7f', '\\u{...}') from a Rust lifetime ('a, 'static)."""
    n = len(raw)
    if i + 2 >= n or raw[i] != "'":
        return False
    if raw[i + 1] == "\\":
        j = i + 2
        if j < n:
            j += 1
        while j < n and raw[j] != "'":
            if raw[j] in " \t":
                return False
            j += 1
        return j < n and raw[j] == "'"
    return raw[i + 2] == "'"


def _strip_c_comments_preserving_code_lines(lines: list[str], *, nested_block: bool = False) -> list[tuple[int, str]]:
    """Remove /* ... */ and // ... comments from C/C++/Rust lines while keeping
    original leading indentation on surviving code lines and preserving original
    non-comment blank lines. Returns list of (0-based line index, line_text).
    """
    result: list[tuple[int, str]] = []
    block_depth = 0
    for idx, raw in enumerate(lines):
        if not raw.strip() and block_depth == 0:
            result.append((idx, raw))
            continue
        out: list[str] = []
        i, n = 0, len(raw)
        had_comment = False
        in_str: str | None = None
        while i < n:
            ch = raw[i]
            nxt = raw[i + 1] if i + 1 < n else ""
            if block_depth > 0:
                had_comment = True
                if nested_block and ch == "/" and nxt == "*":
                    block_depth += 1
                    i += 2
                elif ch == "*" and nxt == "/":
                    block_depth -= 1
                    i += 2
                else:
                    i += 1
                continue
            if in_str is not None:
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(nxt)
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch == '"' or (ch == "'" and _is_char_literal_start(raw, i)):
                in_str = ch
                out.append(ch)
                i += 1
            elif ch == "/" and nxt == "*":
                block_depth = 1
                had_comment = True
                i += 2
            elif ch == "/" and nxt == "/":
                had_comment = True
                break
            else:
                out.append(ch)
                i += 1
        cleaned = "".join(out)
        if had_comment and not cleaned.strip():
            # Drop lines that consisted purely of comments.
            continue
        result.append((idx, cleaned))
    return result


_ELLIPSIS_TOKENS = {"...", "/* ... */", "// ..."}


def _is_ellipsis_line(line: str) -> bool:
    return line.strip() in _ELLIPSIS_TOKENS


def _match_ordered_segments(
    src_indexed: list[tuple[int, str]],
    segments: list[list[str]],
) -> tuple[int, int] | None:
    """Match non-empty code segments in strict order against indexed source lines."""
    cursor = 0
    first_idx: int | None = None
    last_idx = 0
    for seg in segments:
        found_at = None
        limit = len(src_indexed) - len(seg)
        for pos in range(cursor, limit + 1):
            window = src_indexed[pos:pos + len(seg)]
            if all(s.rstrip() == q.rstrip() for (_, s), q in zip(window, seg)):
                found_at = pos
                break
        if found_at is None:
            return None
        if first_idx is None:
            first_idx = src_indexed[found_at][0]
        last_idx = src_indexed[found_at + len(seg) - 1][0]
        cursor = found_at + len(seg)
    if first_idx is None:
        return None
    return first_idx, last_idx


def _match_quote_lines(src_lines: list[str], quote_lines: list[str], suffix: str) -> tuple[str | None, int, int]:
    """Match quote_lines against src_lines with strict leading-indentation preservation.

    Returns (match_kind, rel_start_idx, rel_end_idx_inclusive) or (None, 0, 0).
    - exact: identical line count and exact leading indentation (trailing whitespace ignored).
    - comment_elided: C/C++/Rust source contained comments; after stripping comment-only lines
      from both source and quote, every remaining line matches with exact leading indentation.
    - contiguous_subspan: quote_lines (>= 3 non-empty lines or >= 50% of src_lines) is an exact
      contiguous subslice of src_lines (or comment-elided src_lines) with exact leading indentation.
    - ellipsis_elided: quote explicitly uses `...` lines to elide middle blocks while every
      non-ellipsis segment matches real ordered source lines with exact leading indentation.
    """
    if not quote_lines:
        return None, 0, 0
    if len(quote_lines) == len(src_lines) and all(s.rstrip() == q.rstrip() for s, q in zip(src_lines, quote_lines)):
        return "exact", 0, len(src_lines) - 1

    # Explicit ellipsis elision (`...`): only when the quote explicitly marks elided lines.
    if any(_is_ellipsis_line(q) for q in quote_lines):
        raw_segs: list[list[str]] = []
        cur: list[str] = []
        for q in quote_lines:
            if _is_ellipsis_line(q):
                if cur:
                    raw_segs.append(cur)
                    cur = []
            else:
                cur.append(q)
        if cur:
            raw_segs.append(cur)
        # Trim blank lines adjacent to ellipsis markers and require >=2 segments and >=3 code lines.
        segs: list[list[str]] = []
        for seg in raw_segs:
            lo_s = 0
            hi_s = len(seg)
            while lo_s < hi_s and not seg[lo_s].strip():
                lo_s += 1
            while hi_s > lo_s and not seg[hi_s - 1].strip():
                hi_s -= 1
            if lo_s < hi_s:
                segs.append(seg[lo_s:hi_s])
        total_code_lines = sum(sum(1 for ln in seg if ln.strip()) for seg in segs)
        if len(segs) >= 2 and total_code_lines >= 3:
            matched = _match_ordered_segments(list(enumerate(src_lines)), segs)
            if matched is not None:
                return "ellipsis_elided", matched[0], matched[1]
            if suffix.lower() in _COMMENT_SUFFIXES:
                nested = suffix.lower() == ".rs"
                stripped_src = [(idx, t) for idx, t in _strip_c_comments_preserving_code_lines(src_lines, nested_block=nested) if t.strip()]
                stripped_segs = [
                    [t for _, t in _strip_c_comments_preserving_code_lines(seg, nested_block=nested) if t.strip()]
                    for seg in segs
                ]
                stripped_segs = [s for s in stripped_segs if s]
                if len(stripped_segs) >= 2 and sum(len(s) for s in stripped_segs) >= 3:
                    matched_c = _match_ordered_segments(stripped_src, stripped_segs)
                    if matched_c is not None:
                        return "ellipsis_elided", matched_c[0], matched_c[1]
        return None, 0, 0

    # Contiguous subspan against exact source lines (never matches dropped middle blank lines
    # or modified indentation).
    if len(quote_lines) < len(src_lines):
        nonempty_q = sum(1 for q in quote_lines if q.strip())
        if nonempty_q >= 3 or (len(quote_lines) * 2 >= len(src_lines) and nonempty_q >= 2):
            for start in range(len(src_lines) - len(quote_lines) + 1):
                window = src_lines[start:start + len(quote_lines)]
                if all(s.rstrip() == q.rstrip() for s, q in zip(window, quote_lines)):
                    return "contiguous_subspan", start, start + len(quote_lines) - 1

    if suffix.lower() in _COMMENT_SUFFIXES:
        nested = suffix.lower() == ".rs"
        stripped_src = _strip_c_comments_preserving_code_lines(src_lines, nested_block=nested)
        if len(stripped_src) < len(src_lines):
            stripped_q = _strip_c_comments_preserving_code_lines(quote_lines, nested_block=nested)
            src_texts = [t for _, t in stripped_src]
            q_texts = [t for _, t in stripped_q]
            if q_texts and len(q_texts) == len(src_texts) and all(
                s.rstrip() == q.rstrip() for s, q in zip(src_texts, q_texts)
            ):
                return "comment_elided", stripped_src[0][0], stripped_src[-1][0]
            # Also tolerate a single blank line adjacent to an elided block comment, while still
            # requiring exact leading indentation on every non-empty code line.
            src_code = [(idx, t) for idx, t in stripped_src if t.strip()]
            q_code = [t for _, t in stripped_q if t.strip()]
            if q_code and len(q_code) == len(src_code) and all(
                s.rstrip() == q.rstrip() for (_, s), q in zip(src_code, q_code)
            ):
                return "comment_elided", src_code[0][0], src_code[-1][0]
            if q_code and len(q_code) < len(src_code) and (len(q_code) >= 3 or len(q_code) * 2 >= len(src_code)):
                for start in range(len(src_code) - len(q_code) + 1):
                    window = src_code[start:start + len(q_code)]
                    if all(s.rstrip() == q.rstrip() for (_, s), q in zip(window, q_code)):
                        return "comment_elided_subspan", window[0][0], window[-1][0]

    return None, 0, 0


def _align_boundary_exact(
    lines: list[str],
    low: int,
    high: int,
    quote_lines: list[str],
    suffix: str,
    *,
    tolerance: int = 2,
) -> tuple[int, int] | None:
    """Align a verbatim quote whose cited ref is off by <= tolerance lines at either end."""
    if len(quote_lines) < 3 or any(_is_ellipsis_line(q) for q in quote_lines):
        return None
    pad_lo = max(1, low - tolerance)
    pad_hi = min(len(lines), high + tolerance)
    window_lines = lines[pad_lo - 1:pad_hi]
    if len(quote_lines) <= len(window_lines):
        for offset in range(len(window_lines) - len(quote_lines) + 1):
            cand_lo = pad_lo + offset
            cand_hi = cand_lo + len(quote_lines) - 1
            if abs(cand_lo - low) <= tolerance and abs(cand_hi - high) <= tolerance:
                if all(s.rstrip() == q.rstrip() for s, q in zip(window_lines[offset:offset + len(quote_lines)], quote_lines)):
                    return cand_lo, cand_hi
    return None


def check_source_span(
    repo: Path,
    audit: dict | None,
    ref: str,
    *,
    max_span_lines: int = 160,
) -> tuple[dict | None, str | None]:
    """Verify a file:start-end span exists and was returned by audited tool calls,
    and authoritatively backfill verbatim source lines from disk."""
    match = EVIDENCE_REF.fullmatch(str(ref or "").strip())
    if not match:
        return None, "invalid_evidence"
    raw, low, high = match.groups()
    low, high = int(low), int(high or low)
    try:
        path = (repo / raw).resolve()
        relative = path.relative_to(repo.resolve()).as_posix()
        if not 1 <= low <= high or high - low >= max_span_lines or path.stat().st_size > 10_000_000:
            raise ValueError("invalid_range")
        lines = path.read_text(encoding="utf-8").splitlines()
        if high > len(lines):
            raise ValueError("out_of_bounds")
        inventory = source_functions(repo, relative)
        base = {"path": relative, "sha256": inventory.get("sha256"), "parser_status": inventory["status"]}
        requirements = [dict(base, start_line=low, end_line=high, symbol="", scope="cited_lines")]
        requirements.extend(
            dict(base, start_line=f["start_line"], end_line=f["end_line"], symbol=f["symbol"], scope="function")
            for f in inventory["functions"] if f["start_line"] <= high and low <= f["end_line"]
        )
        if any(r["status"] != "returned" for r in check_requirements(repo, audit, requirements)):
            raise ValueError("evidence_not_fully_returned")
        verbatim = "\n".join(lines[low - 1:high])
    except (OSError, ValueError, UnicodeError):
        return None, "unverified_evidence"
    return {
        "path": relative,
        "start_line": low,
        "end_line": high,
        "ref": f"{relative}:{low}-{high}",
        "quote": verbatim,
        "quote_match": "host_span_backfill",
        "requirements": requirements,
    }, None


def check_source_quote(repo: Path, audit: dict | None, item: object) -> tuple[dict | None, str | None]:
    match = EVIDENCE_REF.fullmatch(str(item.get("ref", ""))) if isinstance(item, dict) else None
    if not match or not isinstance(item.get("quote"), str):
        return None, "invalid_evidence"
    raw, low, high = match.groups()
    low, high = int(low), int(high or low)
    try:
        path = (repo / raw).resolve()
        relative = path.relative_to(repo.resolve()).as_posix()
        if not 1 <= low <= high or high - low >= 40 or path.stat().st_size > 10_000_000:
            raise ValueError("invalid_range")
        lines = path.read_text(encoding="utf-8").splitlines()
        if high > len(lines):
            raise ValueError("quote_mismatch")
        src_lines = lines[low - 1:high]
        quote_lines = item["quote"].replace("\r\n", "\n").split("\n")
        match_kind, rel_lo, rel_hi = _match_quote_lines(src_lines, quote_lines, path.suffix)
        if match_kind is not None:
            verified_low = low + rel_lo
            verified_high = low + rel_hi
        else:
            aligned = _align_boundary_exact(lines, low, high, quote_lines, path.suffix)
            if aligned is None:
                raise ValueError("quote_mismatch")
            match_kind = "boundary_aligned"
            verified_low, verified_high = aligned
        check_low = min(low, verified_low)
        check_high = max(high, verified_high)
        inventory = source_functions(repo, relative)
        # Explicit references also support config formats without a source suffix.
        base = {"path": relative, "sha256": inventory.get("sha256"), "parser_status": inventory["status"]}
        requirements = [dict(base, start_line=check_low, end_line=check_high, symbol="", scope="cited_lines")]
        requirements.extend(dict(base, start_line=f["start_line"], end_line=f["end_line"],
                                 symbol=f["symbol"], scope="function")
                            for f in inventory["functions"] if f["start_line"] <= check_high and check_low <= f["end_line"])
        if any(r["status"] != "returned" for r in check_requirements(repo, audit, requirements)):
            raise ValueError("evidence_not_fully_returned")
        backfilled = "\n".join(lines[verified_low - 1:verified_high])
    except (OSError, ValueError, UnicodeError):
        return None, "unverified_evidence"
    return {
        "path": relative,
        "start_line": verified_low,
        "end_line": verified_high,
        "ref": f"{relative}:{verified_low}-{verified_high}",
        "quote": backfilled,
        "quote_match": match_kind,
        "requirements": requirements,
    }, None
