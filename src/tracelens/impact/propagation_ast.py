"""Conservative AST call-site analysis, prioritized reverse BFS, and Tier A/Tier B inversion."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Any

from tracelens.contracts import DomainAssumption, ParamProvenance
from tracelens.impact.propagation_bfs import collect_reverse_paths
from tracelens.impact.propagation_binding import (
    BoundCallResult,
    CalleeSignature,
    bind_call_arguments,
    callee_param_tuple,
    extract_callee_signature,
    signature_from_param_tuple,
)
from tracelens.impact.propagation_cfg import ForwardingHelper, extract_caller_call_paths
from tracelens.impact.propagation_cfg_models import SolverPathStatus
from tracelens.impact.propagation_z3 import solve_caller_cfg_paths
from tracelens.impact.propagation_z3_seeds import value_matches_var_type

__all__ = [
    "CallSiteAnalysis",
    "analyze_call_site",
    "callee_param_tuple",
    "collect_reverse_paths",
]

_CONTROL_OR_DEFERRED_NODES = (
    ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.IfExp, ast.BoolOp,
    ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
    ast.NamedExpr, ast.Match, ast.With, ast.AsyncWith, ast.Assert,
)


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
    diagnostics: dict[str, Any] = field(default_factory=dict)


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
        if isinstance(node, _CONTROL_OR_DEFERRED_NODES):
            return True
        if isinstance(node, ast.Call) and node is not call:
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


def _complete_tier_a_params(
    caller_sig: CalleeSignature, caller_params: list[str], inv: dict[str, Any], provs: tuple[ParamProvenance, ...],
    runtime_seeds: dict[str, Any] | None, dom: DomainAssumption | None,
) -> tuple[dict[str, Any] | None, tuple[ParamProvenance, ...], str]:
    full = dict(inv)
    full_provs = list(provs)
    eff_dom = dom or DomainAssumption()
    for p, val in full.items():
        if not value_matches_var_type(val, eff_dom.var_types.get(p)):
            return None, (), f"Inverted value {val!r} violates DomainAssumption var_types for '{p}'"
    from tracelens.semantic.solver import eval_python_ast
    for p in caller_params:
        if p in full:
            continue
        if runtime_seeds and p in runtime_seeds:
            if not value_matches_var_type(runtime_seeds[p], eff_dom.var_types.get(p)):
                return None, (), f"Runtime seed for '{p}' violates DomainAssumption"
            full[p] = runtime_seeds[p]
            full_provs.append(ParamProvenance(p, "runtime_seeded", repr(runtime_seeds[p]), False))
        elif p in caller_sig.pure_defaults:
            ok_d, dv = eval_python_ast(ast.Expression(body=caller_sig.pure_defaults[p]), {})
            if ok_d and value_matches_var_type(dv, eff_dom.var_types.get(p)):
                full[p] = dv
                full_provs.append(ParamProvenance(p, "declared_default", repr(dv), True))
                continue
            return None, (), f"Unusable default for '{p}'"
        else:
            return None, (), f"Required caller parameter(s) unconstrained: ['{p}']"
    return full, tuple(sorted(full_provs, key=lambda x: x.param)), ""


def _try_tier_a(
    caller_src: str, caller_short: str, fn_node: ast.FunctionDef | ast.AsyncFunctionDef, calls: list[ast.Call],
    callee_sig: CalleeSignature, witness: dict[str, Any], ret_used: bool, caught_in_try: bool,
    allow_tier_b: bool, runtime_seeds: dict[str, Any] | None, dom: DomainAssumption | None,
) -> CallSiteAnalysis | None:
    if allow_tier_b and (len(calls) != 1 or _has_control_or_assign(fn_node, calls[0])):
        return None
    if len(calls) != 1 or _has_control_or_assign(fn_node, calls[0]):
        return None
    caller_sig = extract_callee_signature(caller_src, caller_short)
    if caller_sig is None:
        return None
    if caller_sig.posonly_params or caller_sig.has_vararg or caller_sig.has_kwarg or (caller_sig.is_method and caller_sig.method_kind == "instance"):
        return CallSiteAnalysis(True, ret_used, caught_in_try, False, "unsupported_construct", None, "Caller signature uses positional-only, variadics, or instance method receiver")
    caller_params = list(caller_sig.all_named_params)
    binding = bind_call_arguments(calls[0], callee_sig, set(witness))
    inv, top_st, const_miss, summary, provs = _invert_witness_args(binding, witness, set(caller_params))
    if inv is None:
        if allow_tier_b and not const_miss:
            return None
        return CallSiteAnalysis(True, ret_used, caught_in_try, const_miss, top_st, None, summary)
    full, full_provs, err_msg = _complete_tier_a_params(caller_sig, caller_params, inv, provs, runtime_seeds, dom)
    if full is None:
        return None if allow_tier_b else CallSiteAnalysis(True, ret_used, caught_in_try, False, "ambiguous_not_inverted", None, err_msg)
    return CallSiteAnalysis(True, ret_used, caught_in_try, False, top_st, full, summary, False, full_provs)


def analyze_call_site(
    caller_src: str, caller_short: str, callee_short: str,
    callee_params: tuple[str, ...] | CalleeSignature, witness: dict[str, Any] | None,
    *, allow_tier_b: bool = True, forwarding_helpers: dict[str, ForwardingHelper] | None = None,
    dom: DomainAssumption | None = None, assumptions: DomainAssumption | None = None,
    runtime_seeds: dict[str, Any] | None = None, has_unresolved_dynamic: bool = False,
    caller_aliases: dict[str, str] | None = None, callee_sym: str | None = None,
    truncated_helpers: frozenset[str] = frozenset(),
) -> CallSiteAnalysis:
    """Analyze caller->callee site via fast Tier A syntax check with Tier B CFG/Z3 fallback."""
    eff_dom = dom or assumptions
    caller_sig_chk = extract_callee_signature(caller_src, caller_short)
    from tracelens.impact.propagation_binding import find_fn_node
    fn_node, _ = find_fn_node(caller_src, caller_short)
    if fn_node is None or caller_sig_chk is None:
        return CallSiteAnalysis(False, True, False, False, "not_attempted", None, "Caller AST unavailable")
    calls = _find_matching_calls(fn_node, callee_short)
    ret_used, caught_in_try = _collect_try_and_bare_calls(fn_node, callee_short)
    has_closure = bool(forwarding_helpers or caller_aliases or truncated_helpers)
    if not calls and not (allow_tier_b and has_closure):
        return CallSiteAnalysis(False, False, False, False, "not_attempted", None, "No syntactic call site (reference/indirect)")
    if not witness:
        return CallSiteAnalysis(bool(calls), ret_used, caught_in_try, False, "not_attempted", None, "Syntactic call site present without witness")
    csig = callee_params if isinstance(callee_params, CalleeSignature) else signature_from_param_tuple(callee_short, tuple(callee_params))
    if calls and (tier_a := _try_tier_a(caller_src, caller_short, fn_node, calls, csig, witness, ret_used, caught_in_try, allow_tier_b, runtime_seeds, eff_dom)) is not None:
        return tier_a
    if not allow_tier_b:
        return CallSiteAnalysis(bool(calls), ret_used, caught_in_try, False, "ambiguous_not_inverted", None, "Tier A unable to invert")
    max_iters = min(eff_dom.max_loop_iterations, 4) if eff_dom is not None else 4
    cfg = extract_caller_call_paths(
        caller_src, caller_short, callee_short, csig, set(witness), forwarding_helpers=forwarding_helpers,
        dom=eff_dom, max_loop_iters=max_iters, callee_sym=callee_sym, caller_aliases=caller_aliases, truncated_helpers=truncated_helpers,
    )
    if cfg is None or (not cfg.call_sites and not cfg.has_opaque_paths and not cfg.has_deferred_calls and not calls and cfg.dead_bypassed_calls == 0):
        return CallSiteAnalysis(bool(calls), ret_used, caught_in_try, False, "not_attempted", None, "No reachable call site found in CFG")
    out = solve_caller_cfg_paths(caller_src, caller_short, cfg, witness, dom=eff_dom, runtime_seeds=runtime_seeds, has_unresolved_dynamic=has_unresolved_dynamic)
    has_site = bool(calls or cfg.call_sites) and out.status != SolverPathStatus.UNKNOWN
    diag_dict = {"solver_status": out.status.value, "unresolved_reasons": list(cfg.unresolved_reasons), "diagnostics": list(out.diagnostics), "budget_exhausted": out.budget_exhausted, "has_deferred_calls": cfg.has_deferred_calls, "incomplete_helper_expansion": cfg.incomplete_helper_expansion}
    return CallSiteAnalysis(has_site, ret_used or bool(cfg.call_sites), out.caught_in_try or caught_in_try, False, out.inversion_status, out.caller_input, out.summary, out.exhaustive_unreachable, out.param_provenance, diagnostics=diag_dict)
