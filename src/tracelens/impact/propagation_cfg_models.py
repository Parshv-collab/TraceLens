"""Data models and pure wrapper-inlining helpers for Stage 3.1 P3 caller CFG analysis."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from tracelens.contracts import ParamProvenance
from tracelens.impact.propagation_binding import BoundCallResult
from tracelens.semantic.cfg_models import subst_expr


class SolverPathStatus(str, Enum):
    """Explicit single-path solver outcomes without collapsing distinct failure modes."""

    SOLVED_UNIQUE = "solved_unique"
    SOLVED_NON_UNIQUE = "solved_non_unique"
    AMBIGUOUS = "ambiguous"
    UNSAT = "unsat"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class CallerCfgSolveOutcome:
    """Structured result across all caller CFG call sites."""

    status: SolverPathStatus
    inversion_status: str
    caller_input: dict[str, Any] | None
    param_provenance: tuple[ParamProvenance, ...]
    summary: str
    exhaustive_unreachable: bool = False
    caught_in_try: bool = False


@dataclass(frozen=True)
class ForwardingHelper:
    """Verified-pure callable AST eligible for bounded symbolic wrapper expansion."""

    name: str
    params: tuple[str, ...]
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef
    return_expr: ast.expr | None = None


@dataclass(frozen=True)
class CallSiteCandidate:
    """Single syntactic call to target callee reached along one symbolic CFG path."""

    lineno: int
    guard: ast.expr | None
    arg_binding: BoundCallResult
    bound_exprs: dict[str, ast.expr]
    in_try_block: bool
    path_opaque: bool
    opaque_reasons: tuple[str, ...] = ()
    bounded_by_loop: bool = False


@dataclass
class PathState:
    """Mutable per-path symbolic execution state during caller CFG walking."""

    guard: ast.expr | None
    env: dict[str, ast.expr]
    status: str = "normal"  # normal | return | raise | break | continue
    outcome_expr: ast.expr | None = None
    exc_type: str | None = None
    opaque_vars: set[str] = field(default_factory=set)
    opaque_reasons: list[str] = field(default_factory=list)
    bounded_by_loop: bool = False


@dataclass(frozen=True)
class ExtractedCallerCfg:
    """Complete collection of call sites and coverage soundness flags for one caller function."""

    call_sites: tuple[CallSiteCandidate, ...]
    has_opaque_paths: bool = False
    has_opaque_exception_paths: bool = False
    has_opaque_finally: bool = False
    bounded_by_loop_cap: bool = False
    has_unbounded_loop: bool = False
    budget_exhausted: bool = False
    unresolved_reasons: tuple[str, ...] = ()


def expr_names(expr: ast.AST | None) -> set[str]:
    """Return all identifier names referenced in Load context within `expr`."""
    return {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} if expr else set()


def inline_helpers_in_expr(expr: ast.expr, helpers: dict[str, ForwardingHelper], depth: int = 0) -> ast.expr:
    """Substitute pure single-expression helper calls symbolically up to `depth < 2`."""
    if depth >= 2 or not helpers:
        return copy.deepcopy(expr)

    class _Inliner(ast.NodeTransformer):
        def visit_Call(self, node: ast.Call) -> ast.AST:
            node = self.generic_visit(node)  # type: ignore[assignment]
            cn = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else None)
            if cn and cn in helpers and helpers[cn].return_expr is not None and not node.keywords and not any(isinstance(a, ast.Starred) for a in node.args):
                h = helpers[cn]
                if len(node.args) == len(h.params) and h.return_expr is not None:
                    return subst_expr(inline_helpers_in_expr(h.return_expr, helpers, depth + 1), dict(zip(h.params, node.args)))
            return node

    out = _Inliner().visit(copy.deepcopy(expr))
    ast.fix_missing_locations(out)
    return out  # type: ignore[return-value]
