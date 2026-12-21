"""Local control dependencies for C and Rust, without assuming a build configuration.

Guards are necessary conditions only. A consistent conjunction is never a proof
that a path executes. Byte offsets are relative to a synthetic function body.
"""

from __future__ import annotations

import re
from functools import lru_cache
from importlib.util import find_spec

Guard = tuple[tuple[str, str], ...]
IF = {"if_statement", "if_expression", "conditional_expression"}
SCOPE = {"compound_statement", "block", "case_statement"}
EXIT = {
    "return_expression",
    "return_statement",
    "break_statement",
    "continue_statement",
    "break_expression",
    "continue_expression",
}


def available():
    return all(find_spec(name) for name in ("tree_sitter", "tree_sitter_c", "tree_sitter_rust"))


def combine(*groups: Guard | None) -> Guard | None:
    result = {}
    for group in groups:
        if group is None:
            return None
        for key, value in group:
            if result.setdefault(key, value) != value:
                return None
    return tuple(sorted(result.items()))


def unwrap(node):
    while (
        node
        and node.type in {"expression_statement", "else_clause", "parenthesized_expression"}
        and node.named_child_count == 1
    ):
        node = node.named_child(0)
    return node


def exits(node):
    node = unwrap(node)
    if not node:
        return False
    if node.type in EXIT:
        return True
    if node.type in SCOPE:
        return any(exits(n) for n in node.named_children)
    if node.type in IF:
        return exits(node.child_by_field_name("consequence")) and exits(
            node.child_by_field_name("alternative")
        )
    return False


@lru_cache(maxsize=2)
def language(rust):
    from tree_sitter import Language
    import tree_sitter_c
    import tree_sitter_rust

    return Language((tree_sitter_rust if rust else tree_sitter_c).language())


class Flow:
    def __init__(self, block):
        from tree_sitter import Parser

        rust = block.path.endswith(".rs")
        prefix = "fn f(){" if rust else "int f(){"
        self.body = block.body
        self.prefix = len(prefix)
        self.root = Parser(language(rust)).parse((prefix + self.body + "}").encode()).root_node
        self.errors = self.root.has_error
        self.scope = f"{block.path}:{block.line}"
        self.cache = {}

    def node(self, offset):
        start = self.prefix + len(self.body[:offset].encode())
        return self.root.descendant_for_byte_range(start, start + 1)

    def requirement(self, condition, truth, position):
        cond = unwrap(condition)
        if not cond:
            return ()
        while cond.type == "unary_expression" and cond.text.startswith(b"!"):
            truth = not truth
            cond = unwrap(cond.named_child(0))
            if not cond:
                return ()
        token = cond.text.decode(errors="replace").strip()
        if token in {"true", "false", "0", "1"}:
            return () if (token in {"true", "1"}) == truth else None
        # Re-use a simple flag only within one definition, absent visible writes.
        if cond.type == "identifier" and not re.search(
            r"\b" + re.escape(token) + r"\b\s*(?:[+\-*/|&^]?=(?!=)|\+\+|--)", self.body
        ):
            label = token
        else:
            label = f"if@{position}"
        return ((f"{self.scope}:{label}", str(int(truth))),)

    def at(self, offset):
        if offset not in self.cache:
            self.cache[offset] = self._at(offset)
        return self.cache[offset]

    def _at(self, offset):
        child = self.node(offset)
        facts = []
        while child and (parent := child.parent):
            kind = parent.type
            if kind in IF:
                for name, polarity in (("consequence", True), ("alternative", False)):
                    if child == parent.child_by_field_name(name):
                        facts.append(
                            self.requirement(
                                parent.child_by_field_name("condition"), polarity, parent.start_byte
                            )
                        )
            elif kind in {
                "while_statement",
                "while_expression",
            } and child == parent.child_by_field_name("body"):
                facts.append(
                    self.requirement(
                        parent.child_by_field_name("condition"), True, parent.start_byte
                    )
                )
            elif kind == "binary_expression" and child == parent.child_by_field_name("right"):
                op = parent.child_by_field_name("operator")
                if op and op.text in {b"&&", b"||"}:
                    facts.append(
                        self.requirement(
                            parent.child_by_field_name("left"), op.text == b"&&", parent.start_byte
                        )
                    )
            if child.type in {"match_arm", "case_statement"}:
                # Consecutive C labels may fall through, so do not assert exclusion
                # unless the preceding arm definitely exits.
                label = child
                if child.type == "case_statement":
                    while (
                        (prev := label.prev_named_sibling)
                        and prev.type == child.type
                        and not exits(prev)
                    ):
                        label = prev
                facts.append(((f"{self.scope}:arm@{parent.start_byte}", str(label.start_byte)),))
            if kind in SCOPE and child.type not in {"case_statement", "labeled_statement"}:
                prev = child.prev_named_sibling
                while prev and prev.type not in {"case_statement", "labeled_statement"}:
                    node = unwrap(prev)
                    if exits(node):
                        return None
                    if node and node.type in IF:
                        yes = exits(node.child_by_field_name("consequence"))
                        no = exits(node.child_by_field_name("alternative"))
                        if yes or no:
                            facts.append(
                                self.requirement(
                                    node.child_by_field_name("condition"), no, node.start_byte
                                )
                            )
                    prev = prev.prev_named_sibling
            child = parent
        return combine(*facts)

    def span(self, low, high):
        return combine(self.at(low), self.at(max(low, high - 1)))

    def unconditional_stub(self):
        """A trailing explicit rejection dominates all straight-line statements."""
        fn = self.root.named_child(0)
        body = fn and fn.child_by_field_name("body")
        if self.errors or not body or not body.named_child_count:
            return False
        last = unwrap(body.named_children[-1])
        if not last or not re.fullmatch(
            rb"(?:return\s+)?(?:-(?:ENOSYS|ENOTSUP|EOPNOTSUPP)|Err\([\w:]*?(?:Unsupported|NotImplemented|ENOSYS)\))\s*;?",
            last.text,
        ):
            return False
        return not re.search(
            rb"\b(?:return|goto|if|match|switch|for|while|loop)\b|\?",
            body.text[: last.start_byte - body.start_byte],
        )
