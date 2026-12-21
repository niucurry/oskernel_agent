"""Def-Use handle integrity, existential witness filtering, and grounded counter-evidence."""

from __future__ import annotations

import re

# Items where clauses a and b represent distinct dispatch arms or modes of one interface.
V2_ALTERNATIVES = {"IP03", "SY-A1", "MM02", "MM04"}
V2_CACHE_ITEMS = {"FS-A6"}
# Items requiring same enclosing function body (helpers allowed for PR06/MM-A3/SC-A3 via shared path).
V2_SAME_BODY = {"CC01", "CC02", "CC03", "SY07"}

# Items where clause a resolves a discrete handle/descriptor/slot that clause b must use unperturbed.
HANDLE_IDENTITY_ITEMS = {"FS02", "FS03", "FS04", "FS05", "FS13", "DV05", "IP02"}

# Items whose positive specification explicitly tests error reporting.
ERROR_TARGET_ITEMS = {"FS13", "SY07"}

_SEPARATOR_ONLY = re.compile(r"^\s*\}?\s*else\s*\{?\s*$|^\s*[{}]\s*$")
_PURE_ERROR_RETURN = re.compile(
    r"^\s*(?:return\s+)?(?:-\s*(?:E[A-Z0-9_]+|1)\b|Err\s*\([\w:().,\s]+\))\s*;?\s*$"
)
_STMT_LHS = re.compile(
    r"^\s*(?:let\s+(?:mut\s+)?(?:Some\s*\(\s*)?|"
    r"(?:(?:const|struct|unsigned|signed|long|short|int|usize|isize|i32|u32|i64|u64|auto|File)\s+)+\*?\s*)?"
    r"([A-Za-z_]\w*)\s*\)?\s*(?::[^=;(]+)?=\s*(?!=)"
)
_KEYWORDS = {"if", "while", "for", "match", "switch", "return", "else", "case"}

_COUNTER_CONSTRUCT = re.compile(
    r"\b(?:ENOSYS|EOPNOTSUPP|ENOTSUP|EINVAL|EBADF|EPERM|Unsupported|NotImplemented|"
    r"todo!|unimplemented!|panic!)\b|"
    r"return\s+-\s*1\b|"
    r'"[^"]*?\b\w+:\s*\d+|'
    r"\b(?:cached_kb|free_kb|mem_free)\w*\s*=\s*0\b|"
    r"\b(?:uptime|boot_time|start_time)\b"
)


_CONTROL_HEADER_ONLY = re.compile(
    r"^\s*(?:if|else\s+if|while|for|switch|match)\b[^{;]*\{\s*$|^\s*case\s+[^:]+:\s*\{?\s*$|^\s*default\s*:\s*\{?\s*$"
)
_RETURN_LITERAL_ONLY = re.compile(
    r"^\s*(?:return\s+(?:[0-9]+|true|false|Ok\s*\(\s*[0-9_]+\s*\))\s*;?|Ok\s*\(\s*[0-9_]+\s*\))\s*$"
)


def is_separator_line(text: str) -> bool:
    return bool(_SEPARATOR_ONLY.match(text))


def is_non_action_line(text: str, item_id: str) -> bool:
    """True for pure separator braces (`} else {`), pure literal returns (`return 1;`), or error-only returns."""
    stripped = text.strip()
    if is_separator_line(stripped) or is_error_only_line(stripped, item_id):
        return True
    if item_id not in {"PR06"} and _RETURN_LITERAL_ONLY.match(stripped):
        return True
    return False


def is_error_only_line(text: str, item_id: str) -> bool:
    """True when a line only returns an error code and cannot witness positive execution."""
    if item_id in ERROR_TARGET_ITEMS:
        return False
    return bool(_PURE_ERROR_RETURN.match(text.strip()))


def extract_bound_variable(code: str, start_a: int) -> str | None:
    """Extract the local variable assigned by the statement containing `start_a`, if any."""
    boundary = max(code.rfind(";", 0, start_a), code.rfind("{", 0, start_a), code.rfind("}", 0, start_a))
    semi = code.find(";", start_a)
    stmt = code[boundary + 1 : semi if semi != -1 else len(code)]
    m = _STMT_LHS.match(stmt)
    if not m:
        return None
    var = m.group(1)
    if var in _KEYWORDS or var.startswith("_"):
        return None
    return var


def check_handle_flow(
    code: str,
    start_a: int,
    end_a: int,
    start_b: int,
    end_b: int,
    *,
    item_id: str = "",
) -> str | None:
    """Verify Def-Use continuity and handle identity between clause `a` and clause `b`.

    Returns None when dataflow is valid, or a short diagnostic reason string:
      - 'unused_handle': variable bound by `a` is discarded and never reaches `b`
      - 'corrupted_handle': discrete handle/descriptor bound by `a` is perturbed by arithmetic offset
    """
    if start_a > start_b:
        return None

    # Direct nested call `transfer(lookup(x) + 1, buf)` inside the same expression
    semi_a = code.find(";", end_a)
    if semi_a == -1 or semi_a >= start_b:
        if item_id in HANDLE_IDENTITY_ITEMS:
            between = code[end_a:end_b]
            if re.search(r"^\s*\)*\s*(?:[+^]|-(?!>))\s*[1-9]\d*", between):
                return "corrupted_handle"
        return None

    var = extract_bound_variable(code, start_a)
    if not var:
        return None

    semi_b = code.find(";", end_b)
    stop = semi_b if semi_b != -1 else len(code)
    region = code[semi_a + 1 : stop]
    esc = re.escape(var)

    if not re.search(r"\b" + esc + r"\b", region):
        return "unused_handle"

    if item_id in HANDLE_IDENTITY_ITEMS:
        stmt_b_boundary = max(code.rfind(";", semi_a, start_b), code.rfind("{", semi_a, start_b), semi_a)
        stmt_b = code[stmt_b_boundary + 1 : stop]
        # Detect non-zero arithmetic/bitwise offset applied directly to the discrete handle
        # e.g. `fileread(handle + 1, buf)`, `files[(handle - 1) as usize]`, `let h2 = handle + 1;`
        offset_pat = re.compile(
            r"\b" + esc + r"\s*(?:as\s+\w+\s*)?(?:[+^]|-(?!>|=))\s*(?!0\b)\w+|"
            r"\b(?!0\b)\d+\s*\+\s*" + esc + r"\b"
        )
        if offset_pat.search(stmt_b) or re.search(
            r"=\s*" + esc + r"\s*(?:[+^]|-(?!>|=))\s*(?!0\b)\w+", region
        ):
            return "corrupted_handle"
    return None


def cache_lines_coherent(lines_a: list[dict], lines_b: list[dict]) -> bool:
    """Verify cache lookup (hit/probe) and cache refill (miss) operate on the same cache in one function."""
    files_a = {x["ref"].rsplit(":", 1)[0] for x in lines_a}
    files_b = {x["ref"].rsplit(":", 1)[0] for x in lines_b}
    if not (files_a & files_b):
        return False
    text_a = "\n".join(x.get("text", "") for x in lines_a)
    text_b = "\n".join(x.get("text", "") for x in lines_b)
    has_probe = bool(
        re.search(r"\b(?:get|lookup\w*|find\w*|d_lookup|cache)\b", text_a, re.I)
    )
    has_fill = bool(
        re.search(r"\b(?:insert|put|add|d_add|update|entry)\b", text_b, re.I)
    )
    return has_probe and has_fill


def semantic_counter_grounded(evidence: list[dict], static_verdict: str | None) -> bool:
    """Authorize model-proposed counter-evidence only when anchored in concrete code constructs."""
    if not evidence:
        return False
    if static_verdict and static_verdict != "supported":
        return True
    code = "\n".join(e.get("text", "") for e in evidence)
    return bool(_COUNTER_CONSTRUCT.search(code))
