"""Conservative AST call-site analysis and witness inversion for causal propagation."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass
from typing import Any

from tracelens.source.git_scope import is_test_file
from tracelens.source.graph import ProjectGraph
from tracelens.source.graph_extensions import ExtendedGraphIntel


@dataclass(frozen=True)
class CallSiteAnalysis:
    """Static call-site relationship, return usage, exception handling, and inverted input."""

    has_call_site: bool
    return_used: bool
    caught_in_try: bool
    constant_mismatch: bool
    inversion_status: str  # direct | linear_invertible | constant_match | constant_mismatch | ambiguous_not_inverted | not_attempted
    caller_input: dict[str, Any] | None
    arg_mapping_summary: str


def _parse_fn_node(caller_src: str, caller_short: str) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    try:
        tree = ast.parse(caller_src)
    except SyntaxError:
        return None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == caller_short:
            return node
    return None


def _const_val(node: ast.AST) -> tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        if type(node.operand.value) is int:
            return True, -node.operand.value
    return False, None


def _invert_single_expr(expr: ast.AST, target_val: Any, caller_params: set[str]) -> tuple[str, str, Any] | None:
    """Strictly invert only direct or unambiguous single-variable affine expressions."""
    if isinstance(expr, ast.Name) and expr.id in caller_params:
        return ("direct", expr.id, target_val)
    ok_c, cv = _const_val(expr)
    if ok_c:
        return ("constant_match" if (cv == target_val and type(cv) is type(target_val)) else "constant_mismatch", "", cv)
    if type(target_val) is not int or isinstance(expr, ast.BoolOp) or not isinstance(expr, ast.BinOp):
        return None
    left, right = expr.left, expr.right
    if isinstance(expr.op, ast.Add):
        for var_n, con_n in ((left, right), (right, left)):
            ok_k, k = _const_val(con_n)
            if ok_k and type(k) is int and isinstance(var_n, ast.Name) and var_n.id in caller_params:
                return ("linear_invertible", var_n.id, target_val - k)
    elif isinstance(expr.op, ast.Sub) and isinstance(left, ast.Name) and left.id in caller_params:
        ok_k, k = _const_val(right)
        if ok_k and type(k) is int:
            return ("linear_invertible", left.id, target_val + k)
    elif isinstance(expr.op, ast.Mult):
        for var_n, con_n in ((left, right), (right, left)):
            ok_k, k = _const_val(con_n)
            if ok_k and type(k) is int and k != 0 and isinstance(var_n, ast.Name) and var_n.id in caller_params:
                if target_val % k == 0:
                    return ("linear_invertible", var_n.id, target_val // k)
    return None


def _collect_try_and_bare_calls(fn_node: ast.AST, callee_short: str) -> tuple[bool, bool]:
    """Return (any_bare_stmt_only, all_calls_in_try)."""
    in_try_ids: set[int] = set()
    bare_stmt_ids: set[int] = set()
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Try):
            for st in node.body:
                for sub in ast.walk(st):
                    if isinstance(sub, ast.Call):
                        in_try_ids.add(id(sub))
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            bare_stmt_ids.add(id(node.value))

    matching: list[ast.Call] = []
    for node in ast.walk(fn_node):
        if isinstance(node, ast.Call):
            lbl = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else None)
            if lbl == callee_short:
                matching.append(node)
    if not matching:
        return False, False
    all_bare = all(id(c) in bare_stmt_ids for c in matching)
    all_caught = all(id(c) in in_try_ids for c in matching)
    return not all_bare, all_caught


def _find_matching_calls(fn_node: ast.AST, callee_short: str) -> list[ast.Call]:
    return [
        n for n in ast.walk(fn_node)
        if isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id == callee_short)
            or (isinstance(n.func, ast.Attribute) and n.func.attr == callee_short)
        )
    ]


def _build_call_arg_map(
    call: ast.Call, callee_params: tuple[str, ...],
) -> dict[str, ast.expr] | None:
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return None
    arg_map: dict[str, ast.expr] = {
        callee_params[i]: a for i, a in enumerate(call.args) if i < len(callee_params)
    }
    for kw in call.keywords:
        if kw.arg:
            arg_map[kw.arg] = kw.value
    return arg_map


def _invert_witness_args(
    arg_map: dict[str, ast.expr], witness: dict[str, Any], caller_param_set: set[str],
) -> tuple[dict[str, Any] | None, str, bool, str]:
    """Return (inverted_args, top_status, constant_mismatch, summary)."""
    inverted: dict[str, Any] = {}
    statuses: list[str] = []
    summaries: list[str] = []
    for w_param, w_val in witness.items():
        expr = arg_map.get(w_param)
        if expr is None:
            return None, "ambiguous_not_inverted", False, f"Parameter '{w_param}' uses callee default or unmapped slot"
        res = _invert_single_expr(expr, w_val, caller_param_set)
        if res is None:
            return None, "ambiguous_not_inverted", False, f"Non-invertible expression '{ast.unparse(expr)}' for '{w_param}'"
        st, c_param, inv_val = res
        statuses.append(st)
        if st == "constant_mismatch":
            return None, "constant_mismatch", True, f"Constant arg {inv_val!r} mismatches witness {w_param}={w_val!r}"
        if c_param:
            if c_param in inverted and inverted[c_param] != inv_val:
                return None, "ambiguous_not_inverted", False, f"Conflicting constraints on caller parameter '{c_param}'"
            inverted[c_param] = inv_val
            summaries.append(f"{w_param} <- {ast.unparse(expr)} ({c_param}={inv_val!r})")
        else:
            summaries.append(f"{w_param} == {inv_val!r} (constant match)")
    top_st = "linear_invertible" if "linear_invertible" in statuses else ("direct" if "direct" in statuses else "constant_match")
    return inverted, top_st, False, "; ".join(summaries)


def analyze_call_site(
    caller_src: str, caller_short: str, callee_short: str,
    callee_params: tuple[str, ...], witness: dict[str, Any] | None,
) -> CallSiteAnalysis:
    """Analyze how `caller_short` calls `callee_short` and conservatively invert `witness`."""
    fn_node = _parse_fn_node(caller_src, caller_short)
    if fn_node is None:
        return CallSiteAnalysis(False, True, False, False, "not_attempted", None, "Caller AST unavailable")
    calls = _find_matching_calls(fn_node, callee_short)
    if not calls:
        return CallSiteAnalysis(False, False, False, False, "not_attempted", None, "No syntactic call site (reference/indirect)")
    ret_used, caught_in_try = _collect_try_and_bare_calls(fn_node, callee_short)
    caller_params = [a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs) if a.arg not in ("self", "cls")]
    if not witness:
        return CallSiteAnalysis(True, ret_used, caught_in_try, False, "not_attempted", None, "Syntactic call site present without witness")
    arg_map = _build_call_arg_map(calls[0], callee_params)
    if arg_map is None:
        return CallSiteAnalysis(True, ret_used, caught_in_try, False, "ambiguous_not_inverted", None, "Starred call args cannot be inverted unambiguously")
    inverted, top_st, const_miss, summary = _invert_witness_args(arg_map, witness, set(caller_params))
    if inverted is None:
        return CallSiteAnalysis(True, ret_used, caught_in_try, const_miss, top_st, None, summary)
    missing_req = [p for p in caller_params[: max(0, len(caller_params) - len(fn_node.args.defaults))] if p not in inverted]
    if missing_req:
        return CallSiteAnalysis(True, ret_used, caught_in_try, False, "ambiguous_not_inverted", None, f"Required caller parameter(s) unconstrained: {missing_req}")
    return CallSiteAnalysis(True, ret_used, caught_in_try, False, top_st, inverted, summary)


def callee_param_tuple(src: str, callee_short: str) -> tuple[str, ...]:
    """Return non-receiver positional parameter names for `callee_short`."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == callee_short:
            return tuple(a.arg for a in (*n.args.posonlyargs, *n.args.args) if a.arg not in ("self", "cls"))
    return ()


def _build_reverse_edges(graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None) -> dict[str, list[tuple[str, str]]]:
    rev_edges: dict[str, list[tuple[str, str]]] = {}
    for caller, callee, kind in graph.call_edges:
        if caller in graph.symbols and callee in graph.symbols and caller != callee:
            rev_edges.setdefault(callee, []).append((caller, f"call:{kind}"))
    if ext_intel is not None:
        for dec_fn, decorator in ext_intel.decorator_edges:
            rev_edges.setdefault(decorator, []).append((dec_fn, "decorator"))
        for owner, cb, cb_kind in ext_intel.callback_edges:
            rev_edges.setdefault(cb, []).append((owner, cb_kind))
    return rev_edges


def _static_import_refs(root_sym: str, graph: ProjectGraph, caller_files: set[str]) -> list[tuple[str, tuple[str, ...], str]]:
    root_file = graph.symbols[root_sym].file if root_sym in graph.symbols else ""
    root_mod = next((q for q, s in graph.symbols.items() if s.kind == "module" and s.file == root_file), None)
    refs: list[tuple[str, tuple[str, ...], str]] = []
    for mod_q, imps in sorted(graph.imports.items()):
        m_info = graph.symbols.get(mod_q)
        if m_info is None or is_test_file(m_info.file) or m_info.file in caller_files:
            continue
        if root_sym in imps or (root_mod and root_mod in imps):
            refs.append((mod_q, (root_sym, mod_q), "static_import_ref"))
    return refs


def collect_reverse_paths(
    root_sym: str, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None, max_hops: int = 4,
) -> list[tuple[str, tuple[str, ...], str]]:
    """Return [(caller_sym, (root -> ... -> caller), rel_hint)] via cycle-safe reverse BFS."""
    rev_edges = _build_reverse_edges(graph, ext_intel)
    seen: set[str] = {root_sym}
    q: deque[tuple[str, tuple[str, ...]]] = deque([(root_sym, (root_sym,))])
    out: list[tuple[str, tuple[str, ...], str]] = []
    while q:
        cur, path = q.popleft()
        if len(path) - 1 >= max_hops:
            continue
        for nxt, hint in sorted(rev_edges.get(cur, ())):
            if nxt in seen or is_test_file(graph.symbols[nxt].file):
                continue
            seen.add(nxt)
            new_path = (*path, nxt)
            if graph.symbols[nxt].kind in ("function", "method", "module"):
                out.append((nxt, new_path, hint))
            q.append((nxt, new_path))
    caller_files = {graph.symbols[s].file for s in seen if s in graph.symbols}
    return [*out, *_static_import_refs(root_sym, graph, caller_files)]
