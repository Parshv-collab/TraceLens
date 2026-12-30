"""Conservative AST call-site analysis, prioritized reverse BFS, and Tier A/Tier B inversion."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import DomainAssumption, ParamProvenance
from tracelens.impact.propagation_binding import (
    BoundCallResult,
    CalleeSignature,
    bind_call_arguments,
    callee_param_tuple,
    extract_callee_signature,
    signature_from_param_tuple,
)
from tracelens.impact.propagation_cfg import ForwardingHelper, extract_caller_call_paths
from tracelens.impact.propagation_z3 import solve_caller_cfg_paths
from tracelens.source.git_scope import is_test_file
from tracelens.source.graph import ProjectGraph
from tracelens.source.graph_extensions import ExtendedGraphIntel

__all__ = [
    "CallSiteAnalysis",
    "analyze_call_site",
    "callee_param_tuple",
    "collect_reverse_paths",
]

_API_CONF_RANK: dict[str, int] = {"high": 3, "medium": 2, "low": 1, "none": 0}


@dataclass(frozen=True)
class CallSiteAnalysis:
    """Static call-site relationship, return usage, exception handling, and inverted input."""

    has_call_site: bool
    return_used: bool
    caught_in_try: bool
    constant_mismatch: bool
    inversion_status: str
    caller_input: dict[str, Any] | None
    arg_mapping_summary: str
    exhaustive_unreachable: bool = False
    param_provenance: tuple[ParamProvenance, ...] = ()
    shared_diagnostic: str = ""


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
    matching = _find_matching_calls(fn_node, callee_short)
    if not matching:
        return False, False
    return not all(id(c) in bare_stmt_ids for c in matching), all(id(c) in in_try_ids for c in matching)


def _find_matching_calls(fn_node: ast.AST, callee_short: str) -> list[ast.Call]:
    return [
        n for n in ast.walk(fn_node)
        if isinstance(n, ast.Call)
        and ((isinstance(n.func, ast.Name) and n.func.id == callee_short) or (isinstance(n.func, ast.Attribute) and n.func.attr == callee_short))
    ]


def _has_control_or_assign(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call) -> bool:
    for node in ast.walk(fn_node):
        if isinstance(node, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)):
            return True
    arg_names = {n.id for a in (*call.args, *(k.value for k in call.keywords)) for n in ast.walk(a) if isinstance(n, ast.Name)}
    for st in fn_node.body:
        if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id in arg_names for t in st.targets):
            return True
        if isinstance(st, (ast.AnnAssign, ast.AugAssign)) and isinstance(st.target, ast.Name) and st.target.id in arg_names:
            return True
    return False


def _invert_witness_args(
    binding: BoundCallResult, witness: dict[str, Any], caller_param_set: set[str],
) -> tuple[dict[str, Any] | None, str, bool, str, tuple[ParamProvenance, ...]]:
    if binding.status != "ok":
        st = "unsupported_construct" if binding.status in ("unresolved_variadic", "invalid_arity", "invalid_kw_for_posonly", "duplicate_arg", "unknown_kw") else "ambiguous_not_inverted"
        return None, st, False, binding.reason, ()
    inverted: dict[str, Any] = {}
    statuses, summaries, provs = [], [], []
    for w_param, w_val in witness.items():
        expr = binding.bound_args.get(w_param)
        if expr is None:
            return None, "ambiguous_not_inverted", False, f"Parameter '{w_param}' unmapped", ()
        res = _invert_single_expr(expr, w_val, caller_param_set)
        if res is None:
            return None, "ambiguous_not_inverted", False, f"Non-invertible expression '{ast.unparse(expr)}' for '{w_param}'", ()
        st, c_param, inv_val = res
        statuses.append(st)
        if st == "constant_mismatch":
            return None, "constant_mismatch", True, f"Constant arg {inv_val!r} mismatches witness {w_param}={w_val!r}", ()
        if c_param:
            if c_param in inverted and (inverted[c_param] != inv_val or type(inverted[c_param]) is not type(inv_val)):
                return None, "ambiguous_not_inverted", False, f"Conflicting constraints on caller parameter '{c_param}'", ()
            inverted[c_param] = inv_val
            summaries.append(f"{w_param} <- {ast.unparse(expr)} ({c_param}={inv_val!r})")
            provs.append(ParamProvenance(c_param, "uniquely_determined", repr(inv_val), True))
        else:
            src_lbl = "declared_default" if w_param in binding.default_bound_params else "constant_match"
            summaries.append(f"{w_param} == {inv_val!r} ({src_lbl})")
    top_st = "linear_invertible" if "linear_invertible" in statuses else ("direct" if "direct" in statuses else "constant_match")
    return inverted, top_st, False, "; ".join(summaries), tuple(provs)


def _try_tier_a(
    fn_node: ast.FunctionDef | ast.AsyncFunctionDef, calls: list[ast.Call],
    callee_sig: CalleeSignature, witness: dict[str, Any], ret_used: bool, caught_in_try: bool,
    allow_tier_b: bool, runtime_seeds: dict[str, Any] | None,
) -> CallSiteAnalysis | None:
    if allow_tier_b and (len(calls) != 1 or _has_control_or_assign(fn_node, calls[0])):
        return None
    caller_sig = extract_callee_signature(ast.unparse(fn_node), fn_node.name)
    if caller_sig and (caller_sig.posonly_params or caller_sig.has_vararg or caller_sig.has_kwarg):
        return CallSiteAnalysis(True, ret_used, caught_in_try, False, "unsupported_construct", None, "Caller signature uses positional-only or variadics")
    caller_params = list(caller_sig.all_named_params) if caller_sig else [a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs) if a.arg not in ("self", "cls")]
    binding = bind_call_arguments(calls[0], callee_sig, set(witness))
    inv, top_st, const_miss, summary, provs = _invert_witness_args(binding, witness, set(caller_params))
    if inv is None:
        if allow_tier_b and not (const_miss and not _has_control_or_assign(fn_node, calls[0]) and len(calls) == 1):
            return None
        return CallSiteAnalysis(True, ret_used, caught_in_try, const_miss, top_st, None, summary)
    full = dict(inv)
    full_provs = list(provs)
    for p in caller_params:
        if p in full:
            continue
        if runtime_seeds and p in runtime_seeds:
            full[p] = runtime_seeds[p]
            full_provs.append(ParamProvenance(p, "runtime_seeded", repr(runtime_seeds[p]), False))
        elif caller_sig and p in caller_sig.pure_defaults:
            from tracelens.semantic.solver import eval_python_ast
            ok_d, dv = eval_python_ast(ast.Expression(body=caller_sig.pure_defaults[p]), {})
            if ok_d:
                full[p] = dv
                full_provs.append(ParamProvenance(p, "declared_default", repr(dv), True))
                continue
            return None if allow_tier_b else CallSiteAnalysis(True, ret_used, caught_in_try, False, "ambiguous_not_inverted", None, f"Unusable default for '{p}'")
        else:
            return None if allow_tier_b else CallSiteAnalysis(True, ret_used, caught_in_try, False, "ambiguous_not_inverted", None, f"Required caller parameter(s) unconstrained: ['{p}']")
    return CallSiteAnalysis(True, ret_used, caught_in_try, False, top_st, full, summary, False, tuple(sorted(full_provs, key=lambda x: x.param)))


def analyze_call_site(
    caller_src: str, caller_short: str, callee_short: str,
    callee_params: tuple[str, ...] | CalleeSignature, witness: dict[str, Any] | None,
    *, allow_tier_b: bool = True, forwarding_helpers: dict[str, ForwardingHelper] | None = None,
    dom: DomainAssumption | None = None, assumptions: DomainAssumption | None = None,
    runtime_seeds: dict[str, Any] | None = None, has_unresolved_dynamic: bool = False,
) -> CallSiteAnalysis:
    """Analyze caller->callee site via fast Tier A syntax check with Tier B CFG/Z3 fallback."""
    eff_dom = dom or assumptions
    fn_node = _parse_fn_node(caller_src, caller_short)
    if fn_node is None:
        return CallSiteAnalysis(False, True, False, False, "not_attempted", None, "Caller AST unavailable")
    calls = _find_matching_calls(fn_node, callee_short)
    ret_used, caught_in_try = _collect_try_and_bare_calls(fn_node, callee_short)
    if not calls and not (allow_tier_b and forwarding_helpers):
        return CallSiteAnalysis(False, False, False, False, "not_attempted", None, "No syntactic call site (reference/indirect)")
    if not witness:
        return CallSiteAnalysis(bool(calls), ret_used, caught_in_try, False, "not_attempted", None, "Syntactic call site present without witness")
    csig = callee_params if isinstance(callee_params, CalleeSignature) else signature_from_param_tuple(callee_short, tuple(callee_params))
    if calls and (tier_a := _try_tier_a(fn_node, calls, csig, witness, ret_used, caught_in_try, allow_tier_b, runtime_seeds)) is not None:
        return tier_a
    if not allow_tier_b:
        return CallSiteAnalysis(bool(calls), ret_used, caught_in_try, False, "ambiguous_not_inverted", None, "Tier A unable to invert")
    max_iters = min(eff_dom.max_loop_iterations, 4) if eff_dom is not None else 4
    cfg = extract_caller_call_paths(caller_src, caller_short, callee_short, csig, set(witness), forwarding_helpers=forwarding_helpers, dom=eff_dom, max_loop_iters=max_iters)
    if cfg is None or (not cfg.call_sites and not calls and not forwarding_helpers):
        return CallSiteAnalysis(bool(calls), ret_used, caught_in_try, False, "not_attempted" if not calls else "ambiguous_not_inverted", None, "No reachable call site found in CFG")
    out = solve_caller_cfg_paths(caller_src, caller_short, cfg, witness, dom=eff_dom, runtime_seeds=runtime_seeds, has_unresolved_dynamic=has_unresolved_dynamic)
    return CallSiteAnalysis(True, ret_used or bool(forwarding_helpers), out.caught_in_try or caught_in_try, False, out.inversion_status, out.caller_input, out.summary, out.exhaustive_unreachable, out.param_provenance)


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
    """Return prioritized [(caller_sym, (root -> ... -> caller), rel_hint)] via cycle-safe reverse BFS."""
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
    api_sigs = (ext_intel.public_api_signals or {}) if ext_intel else {}
    out.sort(key=lambda item: (len(item[1]) - 1, -_API_CONF_RANK.get(api_sigs[item[0]].confidence if item[0] in api_sigs else "none", 0), item[0]))
    caller_files = {graph.symbols[s].file for s in seen if s in graph.symbols}
    return [*out, *_static_import_refs(root_sym, graph, caller_files)]
