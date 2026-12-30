"""Z3-assisted CFG backward witness solver with uniqueness, runtime seeds, and soundness gates (Stage 3.1 P3)."""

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
from tracelens.impact.propagation_z3_seeds import (
    apply_runtime_seeds_in_solver,
    extract_model_values,
    fill_unconstrained_params,
    infer_param_sorts,
    solve_ambiguous_with_seeds,
    value_matches_var_type,
    z3_val,
)
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.solver import (
    Z3_SUPPORTED_BINOPS,
    Z3_SUPPORTED_UNARYOPS,
    ast_to_z3,
    eval_python_ast,
)


def _has_z3_unsafe_nodes(expr: ast.AST | None) -> bool:
    if expr is None:
        return False
    for n in ast.walk(expr):
        if isinstance(n, ast.BinOp) and not isinstance(n.op, Z3_SUPPORTED_BINOPS):
            return True
        if isinstance(n, ast.UnaryOp) and not isinstance(n.op, Z3_SUPPORTED_UNARYOPS):
            return True
        if isinstance(n, ast.Constant) and (n.value is None or isinstance(n.value, float)):
            return True
        if isinstance(n, ast.Subscript) and not isinstance(n.slice, ast.Slice):
            return True
    return False


def _encode_site_constraints(
    site: CallSiteCandidate, witness: dict[str, Any], sorts: dict[str, str], z3: Any, ctx: Any,
) -> tuple[Any, dict[str, Any], set[str], set[str]]:
    arg_vars = {n.id for e in site.bound_exprs.values() for n in ast.walk(e) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    guard_vars = {n.id for n in ast.walk(site.guard) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)} if site.guard else set()
    z3_vars: dict[str, Any] = {}
    for v in sorted(arg_vars | guard_vars):
        st = sorts.get(v, "int")
        z3_vars[v] = z3.Bool(v, ctx=ctx) if st == "bool" else (z3.String(v, ctx=ctx) if st == "str" else z3.Int(v, ctx=ctx))
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 500)
    if site.guard is not None:
        zg = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(site.guard))), z3_vars, z3, ctx=ctx)
        solver.add(zg if z3.is_bool(zg) else ((zg != z3.StringVal("", ctx=ctx)) if z3.is_string(zg) else (zg != 0)))
    for wp, wv in witness.items():
        if wp not in site.bound_exprs:
            raise ValueError("Missing bound witness expr")
        zv = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(site.bound_exprs[wp]))), z3_vars, z3, ctx=ctx)
        wt = z3_val(wv, z3, ctx)
        if z3.is_bool(zv) != z3.is_bool(wt) or z3.is_string(zv) != z3.is_string(wt):
            raise ValueError("Type mismatch between bound expression and witness value")
        solver.add(zv == wt)
    return solver, z3_vars, arg_vars, guard_vars


def _check_uniqueness(
    solver: Any, z3_vars: dict[str, Any], cand: dict[str, Any], arg_vars: set[str], guard_vars: set[str], z3: Any, ctx: Any,
) -> tuple[SolverPathStatus, dict[str, bool] | None]:
    def _neq(v: str) -> Any:
        return z3_vars[v] != z3_val(cand[v], z3, ctx)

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


def _verify_ast_candidate(site: CallSiteCandidate, witness: dict[str, Any], full_env: dict[str, Any], dom: DomainAssumption) -> bool:
    for p, val in full_env.items():
        if not value_matches_var_type(val, dom.var_types.get(p)):
            return False
    if site.guard is not None:
        ok_g, gv = eval_python_ast(ast.Expression(body=copy.deepcopy(site.guard)), full_env)
        if not ok_g or not bool(gv):
            return False
    for wp, wv in witness.items():
        ok_a, av = eval_python_ast(ast.Expression(body=copy.deepcopy(site.bound_exprs[wp])), full_env)
        if not ok_a or av != wv or type(av) is not type(wv):
            return False
    return True


def _apply_seeds_after_initial_check(
    ust: SolverPathStatus, umap: dict[str, bool] | None, raw_cand: dict[str, Any],
    solver: Any, z3_vars: dict[str, Any], arg_vars: set[str], guard_vars: set[str],
    sorts: dict[str, str], runtime_seeds: dict[str, Any] | None, z3: Any, ctx: Any,
) -> tuple[SolverPathStatus, dict[str, bool] | None, dict[str, Any], set[str], list[str]]:
    seeded_vars: set[str] = set()
    notes: list[str] = []
    if ust == SolverPathStatus.AMBIGUOUS and runtime_seeds:
        ust, seeded_raw, umap, seeded_vars, s_notes = solve_ambiguous_with_seeds(solver, z3_vars, arg_vars, guard_vars, sorts, runtime_seeds, _check_uniqueness, z3, ctx)
        notes.extend(s_notes)
        if seeded_raw is not None:
            raw_cand = seeded_raw
    elif ust == SolverPathStatus.SOLVED_NON_UNIQUE and runtime_seeds and (guard_vars - arg_vars):
        ok_gs, gs_vars, gs_notes = apply_runtime_seeds_in_solver(solver, z3_vars, runtime_seeds, guard_vars - arg_vars, sorts, z3, ctx)
        notes.extend(gs_notes)
        if ok_gs:
            raw_cand = extract_model_values(z3_vars, solver.model(), z3)
            seeded_vars.update(gs_vars)
            solver.pop()
    return ust, umap, raw_cand, seeded_vars, notes


def _solve_single_site(
    site: CallSiteCandidate, witness: dict[str, Any], sorts: dict[str, str],
    caller_sig: CalleeSignature, runtime_seeds: dict[str, Any] | None, dom: DomainAssumption,
) -> tuple[SolverPathStatus, dict[str, Any] | None, tuple[ParamProvenance, ...], str, list[str]]:
    if site.path_opaque:
        st_op = SolverPathStatus.UNSUPPORTED if any("binding:" in r or "unsupported" in r for r in site.opaque_reasons) else SolverPathStatus.UNKNOWN
        return st_op, None, (), "; ".join(site.opaque_reasons[:2]), list(site.opaque_reasons)
    if _has_z3_unsafe_nodes(site.guard) or any(_has_z3_unsafe_nodes(site.bound_exprs.get(w)) for w in witness) or any(type(wv) not in (bool, int, str) for wv in witness.values()):
        return SolverPathStatus.UNSUPPORTED, None, (), "Expression or witness value outside Z3 subset", []
    try:
        import z3
    except ImportError:
        return SolverPathStatus.UNAVAILABLE, None, (), "z3-solver package unavailable", []
    ctx = z3.Context()
    try:
        solver, z3_vars, arg_vars, guard_vars = _encode_site_constraints(site, witness, sorts, z3, ctx)
    except (ValueError, Exception) as exc:
        return SolverPathStatus.UNSUPPORTED, None, (), str(exc), []
    res = solver.check()
    if res in (z3.unsat, z3.unknown):
        return (SolverPathStatus.UNSAT, None, (), "Path guard + argument constraints UNSAT", []) if res == z3.unsat else (SolverPathStatus.TIMEOUT, None, (), "Z3 solver timeout/unknown", [])
    raw_cand = extract_model_values(z3_vars, solver.model(), z3)
    ust, umap = _check_uniqueness(solver, z3_vars, raw_cand, arg_vars, guard_vars, z3, ctx)
    ust, umap, raw_cand, seeded_vars, notes = _apply_seeds_after_initial_check(ust, umap, raw_cand, solver, z3_vars, arg_vars, guard_vars, sorts, runtime_seeds, z3, ctx)
    if ust in (SolverPathStatus.AMBIGUOUS, SolverPathStatus.TIMEOUT) or umap is None:
        return ust, None, (), ("Under-constrained argument mapping" if ust == SolverPathStatus.AMBIGUOUS else "Z3 uniqueness timeout"), notes
    full, provs, has_non_uniq, reason = fill_unconstrained_params(caller_sig, raw_cand, umap, seeded_vars, runtime_seeds, dom)
    if full is None:
        return SolverPathStatus.AMBIGUOUS, None, (), reason, notes
    if not _verify_ast_candidate(site, witness, full, dom):
        return SolverPathStatus.AMBIGUOUS, None, (), "AST consistency validation failed under Python semantics", notes
    return (SolverPathStatus.SOLVED_NON_UNIQUE if has_non_uniq else SolverPathStatus.SOLVED_UNIQUE), full, provs, f"CFG/Z3 solved at line {site.lineno}", notes


def _summarize_unsolved(
    cfg: ExtractedCallerCfg, statuses: list[SolverPathStatus], reasons: list[str],
    has_unresolved_dynamic: bool, max_queries: int, any_in_try: bool, notes: list[str],
) -> CallerCfgSolveOutcome:
    budget_hit = len(cfg.call_sites) > max_queries or cfg.budget_exhausted
    if budget_hit:
        reasons.append("z3_query_budget_exceeded")
    all_complete = (
        cfg.all_syntactic_calls_accounted and (bool(cfg.call_sites) or cfg.dead_bypassed_calls > 0)
        and not cfg.has_opaque_paths and not cfg.has_opaque_exception_paths and not cfg.has_opaque_finally
        and not cfg.bounded_by_loop_cap and not cfg.has_unbounded_loop and not budget_hit
        and not cfg.has_deferred_calls and not cfg.incomplete_helper_expansion
        and not has_unresolved_dynamic and all(st == SolverPathStatus.UNSAT for st in statuses)
    )
    if all_complete:
        return CallerCfgSolveOutcome(SolverPathStatus.UNSAT, "cfg_unsat_unreachable", None, (), "All modelled CFG call sites proved UNSAT.", exhaustive_unreachable=True, caught_in_try=any_in_try)
    diag = tuple(dict.fromkeys([*reasons, *notes]))
    reason_s = "; ".join(diag[:3])
    if cfg.has_deferred_calls and not statuses:
        return CallerCfgSolveOutcome(SolverPathStatus.UNKNOWN, "deferred_not_executed", None, (), reason_s or "Deferred execution inside lambda/generator", caught_in_try=any_in_try, budget_exhausted=budget_hit, diagnostics=diag)
    for key_st, inv_lbl in ((SolverPathStatus.UNAVAILABLE, "solver_unavailable"), (SolverPathStatus.TIMEOUT, "solver_timeout"), (SolverPathStatus.UNSUPPORTED, "unsupported_construct")):
        if key_st in statuses:
            return CallerCfgSolveOutcome(key_st, inv_lbl, None, (), reason_s, caught_in_try=any_in_try, budget_exhausted=budget_hit, diagnostics=diag)
    if not cfg.call_sites and cfg.dead_bypassed_calls == 0:
        lbl = "incomplete_cfg_unknown" if (cfg.has_opaque_paths or cfg.incomplete_helper_expansion) else "no_discovered_call_sites"
        return CallerCfgSolveOutcome(SolverPathStatus.UNKNOWN, lbl, None, (), reason_s or "No modelled call sites in CFG.", caught_in_try=any_in_try, budget_exhausted=budget_hit, diagnostics=diag)
    if SolverPathStatus.UNSAT in statuses and any(st != SolverPathStatus.UNSAT for st in statuses):
        return CallerCfgSolveOutcome(SolverPathStatus.AMBIGUOUS, "cfg_partial_unsat", None, (), reason_s or "Some paths UNSAT while others remain unmodelled or ambiguous.", caught_in_try=any_in_try, budget_exhausted=budget_hit, diagnostics=diag)
    if SolverPathStatus.UNKNOWN in statuses:
        return CallerCfgSolveOutcome(SolverPathStatus.UNKNOWN, "incomplete_cfg_unknown", None, (), reason_s or "Reachable path unmodelled/opaque.", caught_in_try=any_in_try, budget_exhausted=budget_hit, diagnostics=diag)
    return CallerCfgSolveOutcome(SolverPathStatus.AMBIGUOUS, "ambiguous_not_inverted", None, (), reason_s or "No uniquely solvable path.", caught_in_try=any_in_try, budget_exhausted=budget_hit, diagnostics=diag)


def solve_caller_cfg_paths(
    src: str, caller_short: str, cfg: ExtractedCallerCfg, witness: dict[str, Any],
    *, dom: DomainAssumption | None = None, runtime_seeds: dict[str, Any] | None = None,
    has_unresolved_dynamic: bool = False, max_queries: int = 8,
) -> CallerCfgSolveOutcome:
    """Solve caller CFG call sites via fresh-context Z3, searching budget for unique witnesses."""
    fn, _ = find_fn_node(src, caller_short)
    csig = extract_callee_signature(src, caller_short)
    eff_dom = dom or DomainAssumption()
    if fn is None or csig is None:
        return CallerCfgSolveOutcome(SolverPathStatus.UNSUPPORTED, "unsupported_construct", None, (), "Caller AST unavailable")
    if csig.posonly_params or csig.has_vararg or csig.has_kwarg or (csig.is_method and csig.method_kind == "instance"):
        return CallerCfgSolveOutcome(SolverPathStatus.UNSUPPORTED, "unsupported_construct", None, (), "Caller signature unsupported for keyword worker dispatch")
    sorts = infer_param_sorts(fn, cfg, eff_dom, csig)
    statuses, reasons, notes = [], list(cfg.unresolved_reasons), []
    best_non_uniq: tuple[CallSiteCandidate, dict[str, Any], tuple[ParamProvenance, ...], str] | None = None
    budget_hit = len(cfg.call_sites) > max_queries or cfg.budget_exhausted
    for site in cfg.call_sites[:max_queries]:
        st, cand, provs, r, s_notes = _solve_single_site(site, witness, sorts, csig, runtime_seeds, eff_dom)
        statuses.append(st)
        notes.extend(s_notes)
        if r:
            reasons.append(r)
        if st == SolverPathStatus.SOLVED_UNIQUE and cand is not None:
            summary = f"{r}; params=[{', '.join(f'{p.param}:{p.source}={p.value_repr}' for p in provs)}]"
            return CallerCfgSolveOutcome(st, "cfg_z3_unique", cand, provs, summary, caught_in_try=site.in_try_block, budget_exhausted=budget_hit, diagnostics=tuple(dict.fromkeys(notes)))
        if st == SolverPathStatus.SOLVED_NON_UNIQUE and cand is not None and best_non_uniq is None:
            best_non_uniq = (site, cand, provs, r)
    if best_non_uniq is not None:
        site, cand, provs, r = best_non_uniq
        if budget_hit:
            notes.append("z3_query_budget_exceeded")
        inv_lbl = "cfg_z3_seeded" if any(p.source == "runtime_seeded" for p in provs) and not any(p.source == "guard_constrained" for p in provs) else "cfg_z3_non_unique_guard"
        summary = f"{r}; params=[{', '.join(f'{p.param}:{p.source}={p.value_repr}' for p in provs)}]"
        return CallerCfgSolveOutcome(SolverPathStatus.SOLVED_NON_UNIQUE, inv_lbl, cand, provs, summary, caught_in_try=site.in_try_block, budget_exhausted=budget_hit, diagnostics=tuple(dict.fromkeys(notes)))
    return _summarize_unsolved(cfg, statuses, reasons, has_unresolved_dynamic, max_queries, any(s.in_try_block for s in cfg.call_sites), notes)
