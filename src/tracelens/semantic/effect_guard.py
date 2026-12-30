"""Advisory static side-effect screening (non-security optimization only).

NOTE: AST screening can be bypassed by dynamic Python features and is NEVER a
security boundary. All Tier 2 arbitrary code execution MUST run inside OsSandbox.
For scoped and transitive analysis, prefer `tracelens.semantic.effect_scope`.
"""

from __future__ import annotations

import ast

from tracelens.semantic.effect_ast import scan_stmts_effects
from tracelens.semantic.effect_bindings import build_module_bindings
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS


def detect_external_side_effect_sinks(src: str) -> tuple[str, ...]:
    """Return distinct advisory blocking sink labels found anywhere in `src`."""
    mb = build_module_bindings(src, "<snippet>")
    if mb.parse_failed or mb.tree is None:
        return ()
    labels: list[str] = []
    top_f, _ = scan_stmts_effects(mb.tree.body, mb, owner_sym="<module>", local_params=set(), top_mode=True)
    for f in top_f:
        if f.kind in BLOCKING_EFFECT_KINDS:
            labels.append(f.label)
    for node in ast.walk(mb.tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            fn_f, _ = scan_stmts_effects(node.body, mb, owner_sym=node.name, local_params=set(), top_mode=False)
            for f in fn_f:
                if f.kind in BLOCKING_EFFECT_KINDS:
                    labels.append(f.label)
    return tuple(dict.fromkeys(labels))
