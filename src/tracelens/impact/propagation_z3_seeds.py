"""Sort inference, DomainAssumption validation, and runtime seed constraints for Z3 inversion."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.contracts import DomainAssumption, ParamProvenance
from tracelens.impact.propagation_binding import CalleeSignature
from tracelens.impact.propagation_cfg_models import ExtractedCallerCfg, SolverPathStatus
from tracelens.semantic.solver import eval_python_ast


def value_matches_var_type(val: Any, expected: str | None) -> bool:
    """Validate runtime or solver candidate values strictly against DomainAssumption.var_types."""
    if not expected:
        return True
    if expected == "bool":
        return type(val) is bool
    if expected == "int":
        return type(val) is int
    if expected == "str":
        return type(val) is str
    if expected == "float":
        return type(val) in (int, float) and type(val) is not bool
    if expected == "none":
        return val is None
    if expected == "int_or_none":
        return val is None or type(val) is int
    return True


def _hint_compare_pair(lhs: ast.AST, op: ast.cmpop, rhs: ast.AST, sorts: dict[str, str]) -> None:
    for var_n, con_n in ((lhs, rhs), (rhs, lhs)):
        if isinstance(var_n, ast.Name) and isinstance(con_n, ast.Constant) and var_n.id not in sorts:
            if type(con_n.value) is bool and isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
                sorts[var_n.id] = "bool"
            elif type(con_n.value) is str:
                sorts[var_n.id] = "str"


def _infer_sorts_from_ast(node: ast.AST, sorts: dict[str, str]) -> None:
    pairs = [
        (lhs, op, rhs)
        for sub in ast.walk(node) if isinstance(sub, ast.Compare)
        for lhs, op, rhs in zip([sub.left, *sub.comparators[:-1]], sub.ops, sub.comparators)
    ]
    for lhs, op, rhs in pairs:
        _hint_compare_pair(lhs, op, rhs, sorts)
    changed = True
    while changed:
        changed = False
        for lhs, op, rhs in pairs:
            if not (isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)) and isinstance(lhs, ast.Name) and isinstance(rhs, ast.Name)):
                continue
            if lhs.id in sorts and rhs.id not in sorts:
                sorts[rhs.id], changed = sorts[lhs.id], True
            elif rhs.id in sorts and lhs.id not in sorts:
                sorts[lhs.id], changed = sorts[rhs.id], True


def infer_param_sorts(
    fn: ast.FunctionDef | ast.AsyncFunctionDef, cfg: ExtractedCallerCfg,
    dom: DomainAssumption, caller_sig: CalleeSignature,
) -> dict[str, str]:
    """Infer Z3 variable sorts prioritizing DomainAssumption, annotations, then AST comparisons."""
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


def z3_val(val: Any, z3: Any, ctx: Any) -> Any:
    """Convert Python primitive witness scalar to Z3 constant."""
    if type(val) is bool:
        return z3.BoolVal(val, ctx=ctx)
    if type(val) is int:
        return z3.IntVal(val, ctx=ctx)
    if type(val) is str:
        return z3.StringVal(val, ctx=ctx)
    raise ValueError(f"Unsupported Z3 witness sort: {type(val).__name__}")


def extract_model_values(z3_vars: dict[str, Any], model: Any, z3: Any) -> dict[str, Any]:
    """Evaluate Z3 model bindings cleanly into native Python values."""
    return {
        v: (z3.is_true(model.eval(zv, model_completion=True)) if z3.is_bool(zv) else (model.eval(zv, model_completion=True).as_string() if z3.is_string(zv) else model.eval(zv, model_completion=True).as_long()))
        for v, zv in z3_vars.items()
    }


def apply_runtime_seeds_in_solver(
    solver: Any, z3_vars: dict[str, Any], seeds: dict[str, Any] | None, target_vars: set[str], sorts: dict[str, str], z3: Any, ctx: Any,
) -> tuple[bool, set[str], list[str]]:
    """Push compatible runtime seeds onto solver and detect seed type/constraint conflicts."""
    if not seeds:
        return False, set(), []
    seeded_vars: set[str] = set()
    conflicts: list[str] = []
    solver.push()
    for v in sorted(target_vars):
        if v not in seeds or v not in z3_vars:
            continue
        val = seeds[v]
        if not value_matches_var_type(val, sorts.get(v, "int")):
            conflicts.append(f"seed_type_mismatch:{v}:{type(val).__name__}!={sorts.get(v, 'int')}")
            continue
        solver.add(z3_vars[v] == z3_val(val, z3, ctx))
        seeded_vars.add(v)
    if not seeded_vars:
        solver.pop()
        return False, set(), conflicts
    if solver.check() != z3.sat:
        solver.pop()
        conflicts.append(f"runtime_seed_conflict:{sorted(seeded_vars)}")
        return False, set(), conflicts
    return True, seeded_vars, conflicts


def fill_unconstrained_params(
    caller_sig: CalleeSignature, cand: dict[str, Any], uniq_map: dict[str, bool],
    seeded_vars: set[str], runtime_seeds: dict[str, Any] | None, dom: DomainAssumption,
) -> tuple[dict[str, Any] | None, tuple[ParamProvenance, ...], bool, str]:
    """Attach provenance labels and fill unreferenced required caller params via seeds or defaults."""
    full, provs, has_non_uniq = dict(cand), [], bool(seeded_vars)
    for p in sorted(cand):
        is_seed = p in seeded_vars
        is_u = False if is_seed else uniq_map.get(p, True)
        src = "runtime_seeded" if is_seed else ("uniquely_determined" if is_u else "guard_constrained")
        has_non_uniq = has_non_uniq or (not is_u)
        provs.append(ParamProvenance(p, src, repr(cand[p]), is_u))
    seeds = runtime_seeds or {}
    for p in caller_sig.all_named_params:
        if p in full:
            continue
        if p in seeds and value_matches_var_type(seeds[p], dom.var_types.get(p)):
            full[p] = seeds[p]
            provs.append(ParamProvenance(p, "runtime_seeded", repr(seeds[p]), False))
            has_non_uniq = True
        elif p in caller_sig.pure_defaults:
            ok_d, dv = eval_python_ast(ast.Expression(body=copy.deepcopy(caller_sig.pure_defaults[p])), {})
            if not ok_d:
                return None, (), False, f"Unusable default for caller param '{p}'"
            full[p] = dv
            provs.append(ParamProvenance(p, "declared_default", repr(dv), True))
        else:
            msg = f"Runtime seed for '{p}' violates DomainAssumption" if p in seeds else f"Required caller parameter '{p}' unconstrained without seed/default"
            return None, (), False, msg
    return full, tuple(sorted(provs, key=lambda x: x.param)), has_non_uniq, ""


def solve_ambiguous_with_seeds(
    solver: Any, z3_vars: dict[str, Any], arg_vars: set[str], guard_vars: set[str],
    sorts: dict[str, str], seeds: dict[str, Any] | None, uniqueness_fn: Any, z3: Any, ctx: Any,
) -> tuple[SolverPathStatus, dict[str, Any] | None, dict[str, bool] | None, set[str], list[str]]:
    """Attempt ambiguity resolution by pinning runtime seeds inside the Z3 solver."""
    ok_s, s_vars, conflicts = apply_runtime_seeds_in_solver(solver, z3_vars, seeds, arg_vars | guard_vars, sorts, z3, ctx)
    if not ok_s:
        return SolverPathStatus.AMBIGUOUS, None, None, set(), conflicts
    raw = extract_model_values(z3_vars, solver.model(), z3)
    ust, umap = uniqueness_fn(solver, z3_vars, raw, arg_vars - s_vars, (guard_vars | s_vars) - (arg_vars - s_vars), z3, ctx)
    solver.pop()
    if ust in (SolverPathStatus.AMBIGUOUS, SolverPathStatus.TIMEOUT) or umap is None:
        return ust, None, None, set(), conflicts
    for sv in s_vars:
        umap[sv] = False
    return SolverPathStatus.SOLVED_NON_UNIQUE, raw, umap, s_vars, conflicts
