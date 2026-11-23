import pytest

from experiments.contiki_native_20261120 import matched_bytes as study


@pytest.mark.parametrize(("a", "b", "limit"), [
    (b"abc", b"abcde", 3), (b"x", "λx".encode(), 0), (b"xy", "x猫".encode(), 1),
    (b"", b"abc", 0), ("λ".encode(), "λz".encode(), 2),
])
def test_largest_common_utf8_prefix(a, b, limit):
    assert study.common_limit(a, b) == study.common_limit(b, a) == limit


def test_shared_limit_checks_encoding():
    with pytest.raises(UnicodeDecodeError):
        study.common_limit(b"bad\xff", b"ok")


def test_partial_line_and_original_function_boundaries():
    src = {"p": [b"ab\r\n", b"cd\n", b"ef\n"]}
    funcs = {n: {"path": "p", "start": lo, "end": hi, "bytes": len(raw), "sha256": study.sha(raw)}
             for n, lo, hi, raw in [("a", 1, 2, b"ab\r\ncd\n"), ("b", 3, 3, b"ef\n")]}
    payload, parts = study.describe(["a", "b"], funcs, src, 8)
    assert payload == b"ab\r\ncd\ne"
    assert [(p["complete_function"], p["complete_lines"], p["partial_line_bytes"]) for p in parts] == [(True, 2, 0), (False, 0, 1)]
    assert study.describe(["a"], funcs, src, 3)[1][0]["complete_lines"] == 0
    with pytest.raises(ValueError, match="not enough"):
        study.describe(["a"], funcs, src, 8)
