"""Guard-aware expression call scanner for Stage 3.1 P3 CFG extraction."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.impact.propagation_cfg_models import (
    ForwardingHelper,
    PathState,
    expr_names,
    inline_helpers_in_expr,
    match_forwarding_helper,
)
from tracelens.semantic.cfg_models import and_expr, not_expr, subst_expr, try_const_eval
from tracelens.semantic.effect_bindings import dotted_name

_PURE_BUILTIN_CALLS: frozenset[str] = frozenset({
    "abs", "all", "any", "bool", "dict", "enumerate", "float", "frozenset", "int",
    "isinstance", "len", "list", "max", "min", "range", "repr", "reversed", "round",
    "set", "sorted", "str", "sum", "tuple", "type", "zip",
})


def count_matching_calls_in_ast(
    nodes: ast.AST | list[ast.stmt], callee_short: str, aliases: dict[str, str], callee_sym: str | None,
) -> int:
    """Count syntactic calls matching the target callee within dead/skipped AST regions."""
    items = nodes if isinstance(nodes, list) else [nodes]
    total = 0
    for root in items:
        for nd in ast.walk(root):
            if isinstance(nd, ast.Call) and is_target_call(nd, callee_short, aliases, callee_sym):
                total += 1
    return total


def is_target_call(call: ast.Call, callee_short: str, aliases: dict[str, str], callee_sym: str | None) -> bool:
    """Return True if `call` targets the changed callee under snapshot aliases or direct name."""
    cname = dotted_name(call.func)
    if callee_sym and cname and cname in aliases:
        return aliases[cname] == callee_sym
    lbl = call.func.id if isinstance(call.func, ast.Name) else (call.func.attr if isinstance(call.func, ast.Attribute) else None)
    return lbl == callee_short and not (cname and cname in aliases and callee_sym and aliases[cname] != callee_sym)


def _const_iterable_items(expr: ast.expr, env: dict[str, ast.expr]) -> tuple[str, list[ast.expr]]:
    sub = subst_expr(expr, env)
    if isinstance(sub, (ast.List, ast.Tuple, ast.Set)):
        if not sub.elts:
            return "empty", []
        return ("bounded", list(sub.elts)) if len(sub.elts) <= 4 else ("unbounded", [])
    if isinstance(sub, ast.Dict):
        if not sub.keys:
            return "empty", []
        keys = [k for k in sub.keys if k is not None]
        return ("bounded", keys) if (len(keys) == len(sub.keys) and len(keys) <= 4) else ("unbounded", [])
    if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
        if not sub.value:
            return "empty", []
        return ("bounded", [ast.Constant(c) for c in sub.value]) if len(sub.value) <= 4 else ("unbounded", [])
    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "range" and 1 <= len(sub.args) <= 2 and not sub.keywords:
        ok_vals = [try_const_eval(a, {}) for a in sub.args]
        if all(ok and type(v) is int for ok, v in ok_vals):
            lo, hi = (0, ok_vals[0][1]) if len(ok_vals) == 1 else (ok_vals[0][1], ok_vals[1][1])
            if hi <= lo:
                return "empty", []
            if (hi - lo) <= 4:
                return "bounded", [ast.Constant(i) for i in range(lo, hi)]
    return "unbounded", []


def _mark_opaque(walker: Any, st: PathState, reason: str, *, incomplete_helper: bool = False) -> None:
    walker.has_opaque_paths = True
    if incomplete_helper:
        walker.incomplete_helper_expansion = True
    if reason not in st.opaque_reasons:
        st.opaque_reasons.append(reason)
    if reason not in walker.reasons:
        walker.reasons.append(reason)


def _scan_ifexp(walker: Any, expr: ast.IfExp, st: PathState, in_try: bool, depth: int, aliases: dict[str, str]) -> None:
    scan_expr_calls(walker, expr.test, st, in_try, depth, aliases)
    inl = inline_helpers_in_expr(expr.test, walker.helpers, aliases=aliases)
    test_sub = subst_expr(inl, st.env)
    ok_c, cval = try_const_eval(test_sub, {})
    if ok_c:
        live, dead = (expr.body, expr.orelse) if bool(cval) else (expr.orelse, expr.body)
        walker.dead_bypassed_calls += count_matching_calls_in_ast(dead, walker.callee_short, aliases, walker.callee_sym)
        scan_expr_calls(walker, live, st, in_try, depth, aliases)
        return
    ok_e, r_e = walker._is_pure_expr(test_sub)
    op_r = list(st.opaque_reasons) + ([] if (ok_e and not (expr_names(inl) & st.opaque_vars)) else [r_e or "opaque_ifexp_guard"])
    tb = PathState(and_expr(st.guard, test_sub), dict(st.env), opaque_vars=set(st.opaque_vars), opaque_reasons=list(op_r), opaque_var_reasons=dict(st.opaque_var_reasons), bounded_by_loop=st.bounded_by_loop)
    eb = PathState(and_expr(st.guard, not_expr(test_sub)), dict(st.env), opaque_vars=set(st.opaque_vars), opaque_reasons=list(op_r), opaque_var_reasons=dict(st.opaque_var_reasons), bounded_by_loop=st.bounded_by_loop)
    scan_expr_calls(walker, expr.body, tb, in_try, depth, aliases)
    scan_expr_calls(walker, expr.orelse, eb, in_try, depth, aliases)


def _scan_boolop(walker: Any, expr: ast.BoolOp, st: PathState, in_try: bool, depth: int, aliases: dict[str, str]) -> None:
    cur = PathState(copy.deepcopy(st.guard), dict(st.env), opaque_vars=set(st.opaque_vars), opaque_reasons=list(st.opaque_reasons), opaque_var_reasons=dict(st.opaque_var_reasons), bounded_by_loop=st.bounded_by_loop)
    is_and = isinstance(expr.op, ast.And)
    for idx, val in enumerate(expr.values):
        scan_expr_calls(walker, val, cur, in_try, depth, aliases)
        inl = inline_helpers_in_expr(val, walker.helpers, aliases=aliases)
        v_sub = subst_expr(inl, cur.env)
        ok_c, cval = try_const_eval(v_sub, {})
        if ok_c:
            if (is_and and not bool(cval)) or ((not is_and) and bool(cval)):
                for skipped in expr.values[idx + 1 :]:
                    walker.dead_bypassed_calls += count_matching_calls_in_ast(skipped, walker.callee_short, aliases, walker.callee_sym)
                break
            continue
        ok_e, r_e = walker._is_pure_expr(v_sub)
        if not ok_e or (expr_names(inl) & cur.opaque_vars):
            _mark_opaque(walker, cur, r_e or "opaque_boolop_guard")
        cond = v_sub if is_and else not_expr(v_sub)
        cur.guard = and_expr(cur.guard, cond)


def _scan_comprehension(
    walker: Any, expr: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
    st: PathState, in_try: bool, depth: int, aliases: dict[str, str],
) -> None:
    gens = expr.generators
    if gens:
        scan_expr_calls(walker, gens[0].iter, st, in_try, depth, aliases)
    inner_nodes: list[ast.AST] = [expr.key, expr.value] if isinstance(expr, ast.DictComp) else [expr.elt]
    for g in gens:
        inner_nodes.extend(g.ifs)
    has_calls = any(isinstance(n, ast.Call) for nd in inner_nodes for n in ast.walk(nd))
    if isinstance(expr, ast.GeneratorExp):
        if has_calls:
            walker.has_deferred_calls = True
            _mark_opaque(walker, st, "deferred_generator_call")
        return
    if len(gens) == 1 and isinstance(gens[0].target, ast.Name):
        kind, elts = _const_iterable_items(gens[0].iter, st.env)
        if kind == "empty":
            for nd in inner_nodes:
                walker.dead_bypassed_calls += count_matching_calls_in_ast(nd, walker.callee_short, aliases, walker.callee_sym)
            return
        if kind == "bounded" and not gens[0].is_async:
            for item_e in elts:
                cur = PathState(copy.deepcopy(st.guard), {**st.env, gens[0].target.id: copy.deepcopy(item_e)}, opaque_vars=set(st.opaque_vars), opaque_reasons=list(st.opaque_reasons), opaque_var_reasons=dict(st.opaque_var_reasons), bounded_by_loop=st.bounded_by_loop)
                for if_e in gens[0].ifs:
                    scan_expr_calls(walker, if_e, cur, in_try, depth, aliases)
                    cur.guard = and_expr(cur.guard, subst_expr(inline_helpers_in_expr(if_e, walker.helpers, aliases=aliases), cur.env))
                for nd in ([expr.key, expr.value] if isinstance(expr, ast.DictComp) else [expr.elt]):
                    scan_expr_calls(walker, nd, cur, in_try, depth, aliases)
            return
    if has_calls:
        _mark_opaque(walker, st, "comprehension_iterable_unbounded", incomplete_helper=True)


def _scan_call_node(walker: Any, call: ast.Call, st: PathState, in_try: bool, depth: int, aliases: dict[str, str]) -> None:
    if not isinstance(call.func, (ast.Name, ast.Attribute)):
        scan_expr_calls(walker, call.func, st, in_try, depth, aliases)
    for arg in call.args:
        scan_expr_calls(walker, arg.value if isinstance(arg, ast.Starred) else arg, st, in_try, depth, aliases)
    for kw in call.keywords:
        scan_expr_calls(walker, kw.value, st, in_try, depth, aliases)
    if is_target_call(call, walker.callee_short, aliases, walker.callee_sym):
        walker.target_calls_seen += 1
        walker._record_target_call(call, st, in_try, aliases)
        return
    h: ForwardingHelper | None = match_forwarding_helper(call, walker.helpers, aliases)
    if h is not None:
        walker._expand_wrapper(call, h, st, in_try, depth)
        return
    cname = dotted_name(call.func) or ""
    if cname not in _PURE_BUILTIN_CALLS:
        _mark_opaque(walker, st, f"unexpanded_call:{cname or '<expr>'}", incomplete_helper=bool(walker.helpers or walker.truncated_helpers))


def scan_expr_calls(
    walker: Any, node: ast.AST | None, st: PathState, in_try: bool, depth: int, aliases: dict[str, str],
) -> None:
    """Walk an expression recursively in Python evaluation order, preserving guards and deferral."""
    if node is None:
        return
    if isinstance(node, ast.IfExp):
        _scan_ifexp(walker, node, st, in_try, depth, aliases)
        return
    if isinstance(node, ast.BoolOp):
        _scan_boolop(walker, node, st, in_try, depth, aliases)
        return
    if isinstance(node, ast.Lambda):
        if any(isinstance(n, ast.Call) for n in ast.walk(node.body)):
            walker.has_deferred_calls = True
            _mark_opaque(walker, st, "deferred_lambda_call")
        return
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        _scan_comprehension(walker, node, st, in_try, depth, aliases)
        return
    if isinstance(node, ast.Call):
        _scan_call_node(walker, node, st, in_try, depth, aliases)
        return
    for child in ast.iter_child_nodes(node):
        scan_expr_calls(walker, child, st, in_try, depth, aliases)
