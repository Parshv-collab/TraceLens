"""Independent old/new Z3 divergence-predicate obligation checker for P4 proof gates."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.contracts import DomainAssumption
from tracelens.impact.propagation_binding import CalleeSignature
from tracelens.impact.propagation_cfg_models import CallSiteCandidate, ExtractedCallerCfg
from tracelens.impact.propagation_z3 import _has_z3_unsafe_nodes
from tracelens.impact.propagation_z3_seeds import extract_model_values, infer_param_sorts
from tracelens.semantic.cfg_models import subst_expr
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.solver import ast_to_z3


def _substitute_callee_expr(
    callee_expr: ast.expr, bound_exprs: dict[str, ast.expr], callee_sig: CalleeSignature | None,
) -> tuple[ast.expr | None, str]:
    mapping: dict[str, ast.expr] = {}
    for pname, expr in bound_exprs.items():
        mapping[pname] = copy.deepcopy(expr)
    if callee_sig is not None:
        for pname, def_expr in callee_sig.pure_defaults.items():
            mapping.setdefault(pname, copy.deepcopy(def_expr))
    for node in ast.walk(callee_expr):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id not in mapping:
            return None, f"missing_callee_param_binding:{node.id}"
    return subst_expr(copy.deepcopy(callee_expr), mapping), ""


def _add_guard_and_bounds(
    solver: Any, guard: ast.expr | None, z3_vars: dict[str, Any],
    sorts: dict[str, str], dom: DomainAssumption, z3: Any, ctx: Any,
) -> None:
    if guard is not None:
        zg = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(guard))), z3_vars, z3, ctx=ctx)
        if z3.is_bool(zg):
            solver.add(zg)
        elif z3.is_string(zg):
            solver.add(zg != z3.StringVal("", ctx=ctx))
        else:
            solver.add(zg != 0)
    if dom.int_bounds is not None:
        lo, hi = dom.int_bounds
        for v, zv in z3_vars.items():
            if sorts.get(v, "int") == "int" and z3.is_int(zv):
                solver.add(zv >= lo, zv <= hi)


def _init_z3_vars(
    nodes: list[ast.AST | None], sorts: dict[str, str], z3: Any, ctx: Any,
) -> dict[str, Any]:
    names: set[str] = set()
    for node in nodes:
        if node is None:
            continue
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                names.add(sub.id)
    z3_vars: dict[str, Any] = {}
    for v in sorted(names):
        st = sorts.get(v, "int")
        if st == "bool":
            z3_vars[v] = z3.Bool(v, ctx=ctx)
        elif st == "str":
            z3_vars[v] = z3.String(v, ctx=ctx)
        else:
            z3_vars[v] = z3.Int(v, ctx=ctx)
    return z3_vars


def _site_ob(
    side: str, lineno: int, status: str, discharged: bool, detail: str, *,
    guard_s: str = "", formula_s: str = "",
) -> dict[str, Any]:
    ob: dict[str, Any] = {
        "obligation_id": f"{side}_site_line_{lineno}", "side": side, "site_lineno": lineno,
        "kind": "site_divergence_unsat", "z3_status": status, "discharged": discharged, "detail": detail,
    }
    if guard_s:
        ob["guard"] = guard_s
    if formula_s:
        ob["formula_summary"] = formula_s
    return ob


def _solve_site_z3(
    side: str, site: CallSiteCandidate, in_old: ast.expr, in_new: ast.expr,
    formula_s: str, sorts: dict[str, str], dom: DomainAssumption, timeout_ms: int,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    try:
        import z3
    except ImportError:
        return _site_ob(side, site.lineno, "unavailable", False, "z3-solver_unavailable", formula_s=formula_s), None
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", timeout_ms)
    try:
        z3_vars = _init_z3_vars([site.guard, in_old, in_new], sorts, z3, ctx)
        _add_guard_and_bounds(solver, site.guard, z3_vars, sorts, dom, z3, ctx)
        zo = ast_to_z3(normalize_expression(ast.Expression(body=in_old)), z3_vars, z3, ctx=ctx)
        zn = ast_to_z3(normalize_expression(ast.Expression(body=in_new)), z3_vars, z3, ctx=ctx)
        if z3.is_bool(zo) == z3.is_bool(zn) and z3.is_string(zo) == z3.is_string(zn):
            solver.add(zo != zn)
    except Exception as exc:
        return _site_ob(side, site.lineno, "error", False, f"z3_encode_error:{exc}", formula_s=formula_s), None
    res = solver.check()
    if res == z3.unsat:
        return _site_ob(side, site.lineno, "unsat", True, "all_inputs_in_domain_unsat", formula_s=formula_s), None
    if res == z3.sat:
        cand = extract_model_values(z3_vars, solver.model(), z3)
        return _site_ob(side, site.lineno, "sat", False, f"alternative_divergence_sat:{cand}", formula_s=formula_s), cand
    return _site_ob(side, site.lineno, "unknown", False, f"z3_unknown_or_timeout:{solver.reason_unknown()}", formula_s=formula_s), None


def _check_single_site_divergence(
    *, side: str, site: CallSiteCandidate, old_expr: ast.expr, new_expr: ast.expr,
    old_callee_sig: CalleeSignature | None, new_callee_sig: CalleeSignature | None,
    sorts: dict[str, str], dom: DomainAssumption, timeout_ms: int = 500,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    guard_s = ast.unparse(site.guard) if site.guard is not None else "True"
    in_old, err_o = _substitute_callee_expr(old_expr, site.bound_exprs, old_callee_sig)
    in_new, err_n = _substitute_callee_expr(new_expr, site.bound_exprs, new_callee_sig)
    if in_old is None or in_new is None:
        return _site_ob(side, site.lineno, "error", False, err_o or err_n, guard_s=guard_s), None
    formula_s = f"({guard_s}) && ({ast.unparse(in_old)} != {ast.unparse(in_new)})"
    if any(_has_z3_unsafe_nodes(n) for n in (site.guard, in_old, in_new)):
        return _site_ob(side, site.lineno, "unsupported", False, "guard_or_inlined_callee_outside_z3_subset", formula_s=formula_s), None
    return _solve_site_z3(side, site, in_old, in_new, formula_s, sorts, dom, timeout_ms)


def check_cfg_divergence_obligations(
    *, side: str, cfg: ExtractedCallerCfg, fn: ast.FunctionDef | ast.AsyncFunctionDef,
    caller_sig: CalleeSignature, old_expr: ast.expr, new_expr: ast.expr,
    old_callee_sig: CalleeSignature | None, new_callee_sig: CalleeSignature | None,
    dom: DomainAssumption, timeout_ms: int = 500,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None, dict[str, str]]:
    """Verify full divergence predicate UNSAT independently across every modelled site on `side`."""
    sorts = infer_param_sorts(fn, cfg, dom, caller_sig)
    obligations: list[dict[str, Any]] = []
    alt_cand: dict[str, Any] | None = None
    if not cfg.call_sites and cfg.dead_bypassed_calls > 0:
        obligations.append({
            "obligation_id": f"{side}_dead_bypassed_calls",
            "side": side,
            "site_lineno": None,
            "kind": "dead_branch_unreachable",
            "formula_summary": "False (syntactic branch statically dead)",
            "z3_status": "unsat_dead_branch",
            "discharged": True,
            "detail": f"dead_bypassed_calls={cfg.dead_bypassed_calls}",
        })
        return obligations, None, sorts
    for site in cfg.call_sites:
        ob, cand = _check_single_site_divergence(
            side=side, site=site, old_expr=old_expr, new_expr=new_expr,
            old_callee_sig=old_callee_sig, new_callee_sig=new_callee_sig,
            sorts=sorts, dom=dom, timeout_ms=timeout_ms,
        )
        obligations.append(ob)
        if cand is not None and alt_cand is None:
            alt_cand = cand
    return obligations, alt_cand, sorts


def _parse_single_semantic_expr(src: str) -> tuple[ast.expr | None, str]:
    try:
        return ast.parse(src, mode="eval").body, ""
    except SyntaxError:
        from tracelens.semantic.function_lift import UnsupportedFunctionError, lift_function
        try:
            lifted = lift_function(src)
            return ast.parse(lifted.expression_src, mode="eval").body, ""
        except (UnsupportedFunctionError, SyntaxError) as exc:
            return None, f"unparseable_callee_expression:{exc}"


def parse_semantic_expressions(
    expr_old_src: str, expr_new_src: str,
) -> tuple[ast.expr | None, ast.expr | None, str]:
    """Parse old and new semantic expressions for Z3 full-divergence verification."""
    if not expr_old_src.strip() or not expr_new_src.strip():
        return None, None, "missing_callee_semantic_expressions"
    eo, err_o = _parse_single_semantic_expr(expr_old_src)
    en, err_n = _parse_single_semantic_expr(expr_new_src)
    if eo is None or en is None:
        return None, None, err_o or err_n
    if _has_z3_unsafe_nodes(eo) or _has_z3_unsafe_nodes(en):
        return None, None, "callee_expression_outside_z3_subset"
    return eo, en, ""


def serialize_proof_sites(side: str, cfg: ExtractedCallerCfg | None) -> list[dict[str, Any]]:
    """Serialize modelled call sites on `side` for auditable proof certificates."""
    if cfg is None:
        return []
    return [
        {
            "side": side,
            "lineno": s.lineno,
            "guard": ast.unparse(s.guard) if s.guard is not None else "True",
            "bound_exprs": {k: ast.unparse(v) for k, v in sorted(s.bound_exprs.items())},
            "in_try_block": s.in_try_block,
            "path_opaque": s.path_opaque,
        }
        for s in cfg.call_sites
    ]


def build_proof_certificate(
    *, revisions: dict[str, Any], identities: dict[str, Any], call_sites: list[dict[str, Any]],
    assumptions: dict[str, Any], semantic_exprs: dict[str, Any], obligations: list[dict[str, Any]],
    exclusions: list[str], proven: bool, max_queries: int, alt_cand: dict[str, Any] | None,
    site_sorts: dict[str, dict[str, str]] | None = None, max_loop_iters: int = 4, max_paths: int = 16,
) -> dict[str, Any]:
    """Assemble an auditable P4 proof certificate dictionary."""
    return {
        "proven": proven,
        "proposition": "callee_divergence_unreachable_within_modeled_domain" if proven else "proof_refused",
        "revisions": revisions,
        "source_identities": identities,
        "call_sites": call_sites,
        "assumptions": assumptions,
        "constraints": [o["formula_summary"] for o in obligations if o.get("formula_summary")],
        "semantic_expressions": semantic_exprs,
        "solver_config": {
            "engine": "z3", "version": z3_version_string(), "timeout_ms": 500,
            "fresh_context": True, "max_queries": max_queries,
            "max_loop_iters": max_loop_iters, "max_paths": max_paths,
            "site_sorts": site_sorts or {},
        },
        "obligations": obligations,
        "exclusions": list(dict.fromkeys(exclusions)),
        "alternative_divergence_candidate": alt_cand,
    }


def z3_version_string() -> str:
    """Return installed z3 version string without failing if unavailable."""
    try:
        import z3
        return str(z3.get_version_string())
    except Exception:
        return "unavailable"
