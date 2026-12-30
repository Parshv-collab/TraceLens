"""Data models and pure wrapper-inlining helpers for Stage 3.1 P3 caller CFG analysis."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from tracelens.contracts import ParamProvenance
from tracelens.impact.propagation_binding import BoundCallResult, CalleeSignature, bind_call_arguments
from tracelens.semantic.cfg_models import subst_expr
from tracelens.semantic.effect_bindings import dotted_name


class SolverPathStatus(str, Enum):
    """Explicit single-path solver outcomes without collapsing distinct failure modes."""

    SOLVED_UNIQUE = "solved_unique"
    SOLVED_NON_UNIQUE = "solved_non_unique"
    AMBIGUOUS = "ambiguous"
    UNSAT = "unsat"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"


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
    budget_exhausted: bool = False
    diagnostics: tuple[str, ...] = ()


@dataclass(frozen=True)
class ForwardingHelper:
    """Verified-pure callable AST eligible for bounded symbolic wrapper expansion."""

    name: str
    params: tuple[str, ...]
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef
    return_expr: ast.expr | None = None
    sig: CalleeSignature | None = None
    sym: str = ""
    aliases: dict[str, str] = field(default_factory=dict)
    is_pure: bool = True
    truncated: bool = False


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
    opaque_var_reasons: dict[str, str] = field(default_factory=dict)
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
    dead_bypassed_calls: int = 0
    has_deferred_calls: bool = False
    incomplete_helper_expansion: bool = False
    all_syntactic_calls_accounted: bool = False


def expr_names(expr: ast.AST | None) -> set[str]:
    """Return all identifier names referenced in Load context within `expr`."""
    return {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} if expr else set()


def match_forwarding_helper(
    call: ast.Call, helpers: dict[str, ForwardingHelper], aliases: dict[str, str] | None = None,
) -> ForwardingHelper | None:
    """Resolve `call` to a ForwardingHelper via snapshot aliases or direct name lookup."""
    cname = dotted_name(call.func)
    if cname:
        if aliases and cname in aliases and aliases[cname] in helpers:
            return helpers[aliases[cname]]
        if cname in helpers:
            return helpers[cname]
    short = call.func.id if isinstance(call.func, ast.Name) else (call.func.attr if isinstance(call.func, ast.Attribute) else None)
    if short and not aliases and short in helpers:
        return helpers[short]
    return None


def _bind_helper_expr_args(call: ast.Call, h: ForwardingHelper) -> dict[str, ast.expr] | None:
    if h.sig is not None:
        if h.sig.has_vararg or h.sig.has_kwarg:
            return None
        res = bind_call_arguments(call, h.sig, set(h.sig.all_named_params))
        return res.bound_args if res.status == "ok" else None
    if call.keywords or any(isinstance(a, ast.Starred) for a in call.args) or len(call.args) != len(h.params):
        return None
    return dict(zip(h.params, call.args))


def inline_helpers_in_expr(
    expr: ast.expr, helpers: dict[str, ForwardingHelper], depth: int = 0, aliases: dict[str, str] | None = None,
) -> ast.expr:
    """Substitute pure single-expression helper calls symbolically up to `depth < 2`."""
    if depth >= 2 or not helpers:
        return copy.deepcopy(expr)

    class _Inliner(ast.NodeTransformer):
        def visit_Call(self, node: ast.Call) -> ast.AST:
            node = self.generic_visit(node)  # type: ignore[assignment]
            h = match_forwarding_helper(node, helpers, aliases)
            if h is not None and h.is_pure and not h.truncated and h.return_expr is not None:
                bound = _bind_helper_expr_args(node, h)
                if bound is not None:
                    sub_ret = inline_helpers_in_expr(h.return_expr, helpers, depth + 1, h.aliases or aliases)
                    return subst_expr(sub_ret, bound)
            return node

    out = _Inliner().visit(copy.deepcopy(expr))
    ast.fix_missing_locations(out)
    return out  # type: ignore[return-value]
