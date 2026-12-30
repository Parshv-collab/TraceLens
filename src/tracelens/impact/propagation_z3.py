"""Z3-assisted CFG backward witness solver with uniqueness & AST validation (Stage 3.1 P3)."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.contracts import DomainAssumption, ParamProvenance
from tracelens.impact.propagation_binding import (
    CalleeSignature,
    extract_callee_signature,
    find_fn_node,
)
from tracelens.impact.propagation_cfg_models import (
    CallerCfgSolveOutcome,
    CallSiteCandidate,
    ExtractedCallerCfg,
    SolverPathStatus,
)
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.solver import ast_to_z3, eval_python_ast


def _has_z3_unsafe_nodes(expr: ast.AST | None) -> bool:
    if expr is None:
        return False
    for n in ast.walk(expr):
        if isinstance(n, (ast.FloorDiv, ast.Mod)):
            return True
        if isinstance(n, ast.Constant) and (n.value is None or isinstance(n.value, float)):
            return True
        if isinstance(n, ast.Subscript) and not isinstance(n.slice, ast.Slice):
            return True
    return False


def _infer_param_sorts(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, cfg: ExtractedCallerCfg,
    dom: DomainAssumption, caller_sig: CalleeSignature,
) -> dict[str, str]:
    sorts: dict[str, str] = {}
    for p in caller_sig.all_named_params:
        if p in dom.var_types and dom.var_types[p] in ("bool", "int", "str"):
            sorts[p] = dom.var_types[p]
    for arg in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs):
        if arg.arg in sorts or arg.annotation is None:
            continue
        ann = ast.unparse(arg.annotation).strip()
        if ann in ("bool", "int", "str"):
            sorts[arg.arg] = ann
    for site in cfg.call_sites:
        for w_p, expr in site.bound_exprs.items():
            if isinstance(expr, ast.Name) and expr.id not in sorts and w_p in dom.var_types and dom.var_types[w_p] in ("bool", "int", "str"):
                sorts[expr.id] = dom.var_types[w_p]
        if site.guard is not None:
            _infer_sorts_from_ast(site.guard, sorts)
    for p in caller_sig.all_named_params:
        sorts.setdefault(p, "int")
    return sorts


def _infer_sorts_from_ast(node: ast.AST, sorts: dict[str, str]) -> None:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Compare) and isinstance(sub.left, ast.Name) and sub.comparators:
            r = sub.comparators[0]
            if isinstance(r, ast.Constant):
                if type(r.value) is bool and sub.left.id not in sorts:
                    sorts[sub.left.id] = "bool"
                elif type(r.value) is str and sub.left.id not in sorts:
                    sorts[sub.left.id] = "str"


def _z3_val(val: Any, z3: Any, ctx: Any) -> Any:
    if type(val) is bool:
        return z3.BoolVal(val, ctx=ctx)
    if type(val) is int:
        return z3.IntVal(val, ctx=ctx)
    if type(val) is str:
        return z3.StringVal(val, ctx=ctx)
    raise ValueError(f"Unsupported Z3 witness sort: {type(val).__name__}")


def _encode_site_constraints(
    site: CallSiteCandidate, witness: dict[str, Any], sorts: dict[str, str], z3: Any, ctx: Any,
) -> tuple[Any, dict[str, Any], set[str], set[str]]:
    arg_vars = {n.id for e in site.bound_exprs.values() for n in ast.walk(e) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    guard_vars = {n.id for n in ast.walk(site.guard) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} if site.guard else set()
    z3_vars: dict[str, Any] = {}
    for v in sorted(arg_vars | guard_vars):
        st = sorts.get(v, "int")
        if st == "bool":
            z3_vars[v] = z3.Bool(v, ctx=ctx)
        elif st == "str":
            z3_vars[v] = z3.String(v, ctx=ctx)
        elif st == "int":
            z3_vars[v] = z3.Int(v, ctx=ctx)
        else:
            raise ValueError(f"Unsupported param sort {st}")
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 500)
    if site.guard is not None:
        zg = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(site.guard))), z3_vars, z3, ctx=ctx)
        solver.add(zg if z3.is_bool(zg) else ((zg != z3.StringVal("", ctx=ctx)) if z3.is_string(zg) else (zg != 0)))
    for wp, wv in witness.items():
        if wp not in site.bound_exprs:
            raise ValueError("Missing bound witness expr")
        zv = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(site.bound_exprs[wp]))), z3_vars, z3, ctx=ctx)
        wt = _z3_val(wv, z3, ctx)
        if z3.is_bool(zv) != z3.is_bool(wt) or z3.is_string(zv) != z3.is_string(wt):
            raise ValueError("Type mismatch between bound expression and witness value")
        solver.add(zv == wt)
    return solver, z3_vars, arg_vars, guard_vars


def _extract_model_values(z3_vars: dict[str, Any], model: Any, z3: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for v, zv in z3_vars.items():
        val = model.eval(zv, model_completion=True)
        out[v] = z3.is_true(val) if z3.is_bool(zv) else (val.as_string() if z3.is_string(zv) else val.as_long())
    return out


def _check_uniqueness(
    solver: Any, z3_vars: dict[str, Any], cand: dict[str, Any], arg_vars: set[str], guard_vars: set[str], z3: Any, ctx: Any,
) -> tuple[SolverPathStatus, dict[str, bool] | None]:
    def _neq(v: str) -> Any:
        return z3_vars[v] != _z3_val(cand[v], z3, ctx)

    if arg_vars:
        solver.push()
        solver.add(z3.Or(*[_neq(v) for v in sorted(arg_vars)]))
        r_arg = solver.check()
        solver.pop()
        if r_arg == z3.sat:
            return SolverPathStatus.AMBIGUOUS, None
        if r_arg == z3.unknown:
            return SolverPathStatus.TIMEOUT, None
    uniq_map = {v: True for v in arg_vars}
    for v in sorted(guard_vars - arg_vars):
        solver.push()
        solver.add(_neq(v))
        rg = solver.check()
        solver.pop()
        if rg == z3.unsat:
            uniq_map[v] = True
        elif rg == z3.sat:
            uniq_map[v] = False
        else:
            return SolverPathStatus.TIMEOUT, None
    st = SolverPathStatus.SOLVED_UNIQUE if all(uniq_map.values()) else SolverPathStatus.SOLVED_NON_UNIQUE
    return st, uniq_map


def _verify_ast_candidate(site: CallSiteCandidate, witness: dict[str, Any], full_env: dict[str, Any]) -> bool:
    if site.guard is not None:
        ok_g, gv = eval_python_ast(ast.Expression(body=copy.deepcopy(site.guard)), full_env)
        if not ok_g or not bool(gv):
            return False
    for wp, wv in witness.items():
        ok_a, av = eval_python_ast(ast.Expression(body=copy.deepcopy(site.bound_exprs[wp])), full_env)
        if not ok_a or av != wv or type(av) is not type(wv):
            return False
    return True


def _fill_unconstrained_params(
    caller_sig: CalleeSignature, cand: dict[str, Any], uniq_map: dict[str, bool], runtime_seeds: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, tuple[ParamProvenance, ...], bool, str]:
    full = dict(cand)
    provs: list[ParamProvenance] = []
    has_guard_only = False
    for p in sorted(cand):
        src = "uniquely_determined" if uniq_map.get(p, True) else "guard_constrained"
        if not uniq_map.get(p, True):
            has_guard_only = True
        provs.append(ParamProvenance(p, src, repr(cand[p]), uniq_map.get(p, True)))
    seeds = runtime_seeds or {}
    for p in caller_sig.all_named_params:
        if p in full:
            continue
        if p in seeds:
            full[p] = seeds[p]
            provs.append(ParamProvenance(p, "runtime_seeded", repr(seeds[p]), False))
            has_guard_only = True
        elif p in caller_sig.pure_defaults:
            ok_d, dv = eval_python_ast(ast.Expression(body=copy.deepcopy(caller_sig.pure_defaults[p])), {})
            if not ok_d:
                return None, (), False, f"Unusable default for caller param '{p}'"
            full[p] = dv
            provs.append(ParamProvenance(p, "declared_default", repr(dv), True))
        else:
            return None, (), False, f"Required caller parameter '{p}' unconstrained without seed/default"
    return full, tuple(sorted(provs, key=lambda x: x.param)), has_guard_only, ""


def _solve_single_site(
    site: CallSiteCandidate, witness: dict[str, Any], sorts: dict[str, str],
    caller_sig: CalleeSignature, runtime_seeds: dict[str, Any] | None,
) -> tuple[SolverPathStatus, dict[str, Any] | None, tuple[ParamProvenance, ...], str]:
    if site.path_opaque:
        return (SolverPathStatus.UNSUPPORTED if any("binding:" in r or "unsupported" in r for r in site.opaque_reasons) else SolverPathStatus.AMBIGUOUS), None, (), "; ".join(site.opaque_reasons[:2])
    if _has_z3_unsafe_nodes(site.guard) or any(_has_z3_unsafe_nodes(site.bound_exprs.get(w)) for w in witness):
        return SolverPathStatus.UNSUPPORTED, None, (), "Expression contains operator/value outside Z3 subset"
    if any(type(wv) not in (bool, int, str) for wv in witness.values()):
        return SolverPathStatus.UNSUPPORTED, None, (), "Witness contains value type outside Z3 subset"
    try:
        import z3
    except ImportError:
        return SolverPathStatus.UNAVAILABLE, None, (), "z3-solver package unavailable"
    ctx = z3.Context()
    try:
        solver, z3_vars, arg_vars, guard_vars = _encode_site_constraints(site, witness, sorts, z3, ctx)
    except (ValueError, Exception) as exc:
        return SolverPathStatus.UNSUPPORTED, None, (), str(exc)
    res = solver.check()
    if res == z3.unsat:
        return SolverPathStatus.UNSAT, None, (), "Path guard + argument constraints UNSAT"
    if res == z3.unknown:
        return SolverPathStatus.TIMEOUT, None, (), "Z3 solver timeout/unknown"
    raw_cand = _extract_model_values(z3_vars, solver.model(), z3)
    ust, umap = _check_uniqueness(solver, z3_vars, raw_cand, arg_vars, guard_vars, z3, ctx)
    if ust in (SolverPathStatus.AMBIGUOUS, SolverPathStatus.TIMEOUT) or umap is None:
        return ust, None, (), "Under-constrained argument mapping" if ust == SolverPathStatus.AMBIGUOUS else "Z3 uniqueness timeout"
    full, provs, has_non_uniq, reason = _fill_unconstrained_params(caller_sig, raw_cand, umap, runtime_seeds)
    if full is None:
        return SolverPathStatus.AMBIGUOUS, None, (), reason
    if not _verify_ast_candidate(site, witness, full):
        return SolverPathStatus.AMBIGUOUS, None, (), "AST consistency validation failed under Python semantics"
    st = SolverPathStatus.SOLVED_NON_UNIQUE if has_non_uniq else SolverPathStatus.SOLVED_UNIQUE
    return st, full, provs, f"CFG/Z3 solved at line {site.lineno}"


def _summarize_unsolved(
    cfg: ExtractedCallerCfg, statuses: list[SolverPathStatus], reasons: list[str],
    has_unresolved_dynamic: bool, max_queries: int, any_in_try: bool,
) -> CallerCfgSolveOutcome:
    if len(cfg.call_sites) > max_queries:
        reasons.append("z3_query_budget_exceeded")
    all_complete = (
        not cfg.has_opaque_paths and not cfg.has_opaque_exception_paths and not cfg.has_opaque_finally
        and not cfg.bounded_by_loop_cap and not cfg.has_unbounded_loop and not cfg.budget_exhausted
        and not has_unresolved_dynamic and len(cfg.call_sites) <= max_queries
        and all(st == SolverPathStatus.UNSAT for st in statuses)
    )
    if all_complete:
        return CallerCfgSolveOutcome(SolverPathStatus.UNSAT, "cfg_unsat_unreachable", None, (), "All modelled CFG call sites proved UNSAT.", exhaustive_unreachable=True, caught_in_try=any_in_try)
    reason_s = "; ".join(dict.fromkeys(reasons[:3]))
    for key_st, inv_lbl in (
        (SolverPathStatus.UNAVAILABLE, "solver_unavailable"),
        (SolverPathStatus.TIMEOUT, "solver_timeout"),
        (SolverPathStatus.UNSUPPORTED, "unsupported_construct"),
    ):
        if key_st in statuses:
            return CallerCfgSolveOutcome(key_st, inv_lbl, None, (), reason_s, caught_in_try=any_in_try)
    inv_st = "cfg_partial_unsat" if SolverPathStatus.UNSAT in statuses else "ambiguous_not_inverted"
    return CallerCfgSolveOutcome(SolverPathStatus.AMBIGUOUS, inv_st, None, (), reason_s or "No uniquely solvable path.", caught_in_try=any_in_try)


def solve_caller_cfg_paths(
    src: str, caller_short: str, cfg: ExtractedCallerCfg, witness: dict[str, Any],
    *, dom: DomainAssumption | None = None, runtime_seeds: dict[str, Any] | None = None,
    has_unresolved_dynamic: bool = False, max_queries: int = 8,
) -> CallerCfgSolveOutcome:
    """Solve caller CFG call sites via fresh-context Z3 and verify completeness gates."""
    fn, _ = find_fn_node(src, caller_short)
    csig = extract_callee_signature(src, caller_short)
    if fn is None or csig is None:
        return CallerCfgSolveOutcome(SolverPathStatus.UNSUPPORTED, "unsupported_construct", None, (), "Caller AST unavailable")
    if csig.posonly_params or csig.has_vararg or csig.has_kwarg:
        return CallerCfgSolveOutcome(SolverPathStatus.UNSUPPORTED, "unsupported_construct", None, (), "Caller signature uses positional-only or variadic parameters")
    sorts = _infer_param_sorts(fn, cfg, dom or DomainAssumption(), csig)
    statuses, reasons = [], list(cfg.unresolved_reasons)
    for site in cfg.call_sites[:max_queries]:
        st, cand, provs, r = _solve_single_site(site, witness, sorts, csig, runtime_seeds)
        statuses.append(st)
        if r:
            reasons.append(r)
        if st in (SolverPathStatus.SOLVED_UNIQUE, SolverPathStatus.SOLVED_NON_UNIQUE) and cand is not None:
            inv_lbl = "cfg_z3_unique" if st == SolverPathStatus.SOLVED_UNIQUE else "cfg_z3_non_unique_guard"
            summary = f"{r}; params=[{', '.join(f'{p.param}:{p.source}={p.value_repr}' for p in provs)}]"
            return CallerCfgSolveOutcome(st, inv_lbl, cand, provs, summary, caught_in_try=site.in_try_block)
    return _summarize_unsolved(cfg, statuses, reasons, has_unresolved_dynamic, max_queries, any(s.in_try_block for s in cfg.call_sites))
