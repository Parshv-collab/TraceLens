"""AST try/except/finally and loop CFG stepping helpers for Stage 3.1 P3."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_cfg_expr import count_matching_calls_in_ast, scan_expr_calls
from tracelens.impact.propagation_cfg_models import PathState
from tracelens.semantic.cfg_models import SUPPORTED_EXCEPTION_TYPES, exc_matches_handler, handler_exc_names
from tracelens.semantic.grammar import UnsupportedConstructError, is_str_container_enabled


def _stmt_has_implicit_exc(st: ast.stmt, caught: set[str], dom: DomainAssumption) -> bool:
    for nd in ast.walk(st):
        if isinstance(nd, (ast.Call, ast.Subscript, ast.Attribute, ast.For, ast.AsyncFor)):
            return True
        if isinstance(nd, ast.BinOp) and isinstance(nd.op, (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)) and ("Exception" in caught or bool(caught & {"ZeroDivisionError", "ArithmeticError", "TypeError"})):
            return True
        if is_str_container_enabled(dom) and isinstance(nd, ast.BinOp) and ("Exception" in caught or "TypeError" in caught):
            return True
    return False


def _parse_try_handlers(walker: Any, handlers: list[ast.ExceptHandler]) -> tuple[list[tuple[tuple[str, ...], ast.ExceptHandler]], set[str]]:
    hspecs: list[tuple[tuple[str, ...], ast.ExceptHandler]] = []
    for h in handlers:
        try:
            hspecs.append((handler_exc_names(h), h))
        except UnsupportedConstructError:
            walker.has_opaque_exc = True
            hspecs.append((("Exception",), h))
    return hspecs, {n for hn, _ in hspecs for n in hn}


def _step_finally_block(
    walker: Any, fin: list[ast.stmt], states: list[PathState], *, in_loop: bool, depth: int, aliases: dict[str, str],
) -> list[PathState]:
    out: list[PathState] = []
    for s in states[: walker.max_paths]:
        res = walker.walk(fin, [PathState(s.guard, dict(s.env), "normal", opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop)], in_loop=in_loop, in_try=False, depth=depth, aliases=aliases)
        for rb in res:
            if any("unsupported_stmt:" in r for r in rb.opaque_reasons):
                walker.has_opaque_fin = True
            out.append(PathState(rb.guard, rb.env, s.status, s.outcome_expr, s.exc_type, rb.opaque_vars, rb.opaque_reasons, rb.opaque_var_reasons, rb.bounded_by_loop) if (rb.status == "normal" and s.status != "normal") else rb)
    return out


def step_try_stmt(
    walker: Any, node: ast.Try, norms: list[PathState], *, in_loop: bool, depth: int, aliases: dict[str, str],
) -> list[PathState]:
    """Symbolically step a try/except/else/finally statement preserving all handler exits."""
    hspecs, caught = _parse_try_handlers(walker, node.handlers)
    pre_imp, cur = [], list(norms)
    for idx, b_stmt in enumerate(node.body):
        b_norms, b_done = [s for s in cur if s.status == "normal"], [s for s in cur if s.status != "normal"]
        if not b_norms:
            walker.dead_bypassed_calls += count_matching_calls_in_ast(node.body[idx:], walker.callee_short, aliases, walker.callee_sym)
            break
        if hspecs and _stmt_has_implicit_exc(b_stmt, caught, walker.dom):
            pre_imp.extend(copy.deepcopy(s) for s in b_norms)
        cur = [*b_done, *walker._step_stmt(b_stmt, b_norms, in_loop=in_loop, in_try=True, depth=depth, aliases=aliases)]
    post_try, norm_after = [], []
    for b in cur:
        if b.status == "normal":
            norm_after.append(b)
        elif b.status == "raise" and b.exc_type and (hit := next((h for hn, h in hspecs if exc_matches_handler(b.exc_type, hn)), None)):
            post_try.extend(walker.walk(hit.body, [PathState(b.guard, dict(b.env), opaque_vars=set(b.opaque_vars), opaque_reasons=list(b.opaque_reasons), opaque_var_reasons=dict(b.opaque_var_reasons), bounded_by_loop=b.bounded_by_loop)], in_loop=in_loop, in_try=False, depth=depth, aliases=aliases))
        else:
            post_try.append(b)
    if pre_imp:
        walker.has_opaque_exc = True
        for _, h in hspecs:
            imp_in = [PathState(s.guard, dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=[*s.opaque_reasons, "implicit_exception_handler"], opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=s.bounded_by_loop) for s in pre_imp[: walker.max_paths]]
            post_try.extend(walker.walk(h.body, imp_in, in_loop=in_loop, in_try=False, depth=depth, aliases=aliases))
    post_try.extend(walker.walk(node.orelse, norm_after, in_loop=in_loop, in_try=False, depth=depth, aliases=aliases) if (norm_after and node.orelse) else norm_after)
    return _step_finally_block(walker, node.finalbody, post_try, in_loop=in_loop, depth=depth, aliases=aliases) if node.finalbody else post_try


def step_loop_stmt(
    walker: Any, node: ast.For | ast.While, norms: list[PathState], *, in_try: bool, depth: int, aliases: dict[str, str],
) -> list[PathState]:
    """Bounded range-unroll or opaque loop fallback preserving unmodelled loop flags."""
    for s in norms:
        scan_expr_calls(walker, node.iter if isinstance(node, ast.For) else node.test, s, in_try, depth, aliases)
    is_const_range = (
        isinstance(node, ast.For) and isinstance(node.target, ast.Name)
        and isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Name)
        and node.iter.func.id == "range" and len(node.iter.args) == 1
        and isinstance(node.iter.args[0], ast.Constant) and type(node.iter.args[0].value) is int
    )
    if not is_const_range:
        walker.unbounded_loop = True
        for s in norms:
            scan_expr_calls(walker, node, s, in_try, depth, aliases)
        return [PathState(s.guard, dict(s.env), opaque_vars=set(s.opaque_vars), opaque_reasons=[*s.opaque_reasons, "unbounded_loop"], opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=True) for s in norms]
    n_iter = max(0, node.iter.args[0].value)  # type: ignore[union-attr]
    run_n = min(n_iter, walker.max_loops)
    if n_iter > walker.max_loops:
        walker.bounded_loop = True
    active, done = list(norms), []
    for idx in range(run_n):
        nxt_active = []
        step_in = [PathState(s.guard, {**s.env, node.target.id: ast.Constant(value=idx)}, opaque_vars=set(s.opaque_vars), opaque_reasons=list(s.opaque_reasons), opaque_var_reasons=dict(s.opaque_var_reasons), bounded_by_loop=n_iter > walker.max_loops) for s in active]  # type: ignore[union-attr]
        for rb in walker.walk(node.body, step_in, in_loop=True, in_try=in_try, depth=depth, aliases=aliases):
            if rb.status in ("normal", "continue"):
                nxt_active.append(PathState(rb.guard, rb.env, opaque_vars=rb.opaque_vars, opaque_reasons=rb.opaque_reasons, opaque_var_reasons=rb.opaque_var_reasons, bounded_by_loop=rb.bounded_by_loop))
            elif rb.status == "break":
                done.append(PathState(rb.guard, rb.env, "normal", opaque_vars=rb.opaque_vars, opaque_reasons=rb.opaque_reasons, opaque_var_reasons=rb.opaque_var_reasons, bounded_by_loop=rb.bounded_by_loop))
            else:
                done.append(rb)
        active = nxt_active
    if node.orelse and active:
        active = walker.walk(node.orelse, active, in_loop=False, in_try=in_try, depth=depth, aliases=aliases)
    return [*done, *active]


def check_supported_raise_type(exc: ast.expr | None) -> bool:
    exc_t = exc.id if isinstance(exc, ast.Name) else (exc.func.id if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) else None)
    return exc_t in SUPPORTED_EXCEPTION_TYPES
