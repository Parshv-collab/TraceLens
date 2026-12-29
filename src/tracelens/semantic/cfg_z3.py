"""Z3 SMT equivalence and counterexample solver for lifted CFG paths."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.contracts import DomainAssumption
from tracelens.semantic.cfg_models import BranchState, LiftedCfgDetails
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.solver import ast_to_z3, build_z3_vars


def _has_z3_incompatible_nodes(d_old: LiftedCfgDetails, d_new: LiftedCfgDetails) -> bool:
    for b in (*d_old.terminal_branches, *d_new.terminal_branches):
        for expr in (b.guard, b.outcome_expr):
            if expr is None:
                continue
            for node in ast.walk(expr):
                if isinstance(node, (ast.FloorDiv, ast.Mod)):
                    return True
                if isinstance(node, ast.Constant) and node.value is None:
                    return True
                if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
                    return True
    return False


def _expr_to_z3_bool(g: ast.expr | None, z3_vars: dict[str, Any], z3: Any, ctx: Any) -> Any:
    if g is None:
        return z3.BoolVal(True, ctx=ctx)
    norm = normalize_expression(ast.Expression(body=copy.deepcopy(g)))
    zg = ast_to_z3(norm, z3_vars, z3, ctx=ctx)
    if z3.is_bool(zg):
        return zg
    return (zg != z3.StringVal("", ctx=ctx)) if z3.is_string(zg) else (zg != 0)


def _val_to_z3_typed(e: ast.expr | None, z3_vars: dict[str, Any], z3: Any, ctx: Any) -> tuple[Any, str]:
    if e is None:
        return z3.IntVal(0, ctx=ctx), "none"
    norm = normalize_expression(ast.Expression(body=copy.deepcopy(e)))
    zv = ast_to_z3(norm, z3_vars, z3, ctx=ctx)
    if z3.is_bool(zv):
        return zv, "bool"
    return (zv, "str") if z3.is_string(zv) else (zv, "int")


def _fold_branches_to_z3(
    branches: tuple[BranchState, ...], exc_tags: dict[tuple[str, str], int],
    z3_vars: dict[str, Any], z3: Any, ctx: Any,
) -> tuple[Any, Any, str]:
    ret_kinds: set[str] = set()
    encoded: list[tuple[Any, int, Any]] = []
    for b in branches:
        zg = _expr_to_z3_bool(b.guard, z3_vars, z3, ctx)
        if b.status == "raise":
            key = (b.exc_type or "Exception", ast.unparse(b.outcome_expr) if b.outcome_expr is not None else (b.exc_type or "Exception"))
            tag = exc_tags.setdefault(key, len(exc_tags) + 1)
            zv = z3.IntVal(0, ctx=ctx)
        else:
            tag = 0
            zv, rk = _val_to_z3_typed(b.outcome_expr, z3_vars, z3, ctx)
            ret_kinds.add(rk)
        encoded.append((zg, tag, zv))
    if len(ret_kinds) > 1:
        raise ValueError("Mixed return value types across CFG paths")
    rk_final = next(iter(ret_kinds), "int")
    default_val = z3.BoolVal(False, ctx=ctx) if rk_final == "bool" else (z3.StringVal("", ctx=ctx) if rk_final == "str" else z3.IntVal(0, ctx=ctx))
    tag_acc, val_acc = z3.IntVal(0, ctx=ctx), default_val
    for zg, tag, zv in reversed(encoded):
        tag_acc = z3.If(zg, z3.IntVal(tag, ctx=ctx), tag_acc)
        if tag == 0:
            val_acc = z3.If(zg, zv, val_acc)
    return tag_acc, val_acc, rk_final


def _extract_z3_model(z3_vars: dict[str, Any], model: Any, z3: Any) -> dict[str, Any]:
    cand: dict[str, Any] = {}
    for v, zv in z3_vars.items():
        val = model.eval(zv, model_completion=True)
        if z3.is_bool(zv):
            cand[v] = z3.is_true(val)
        elif z3.is_string(zv):
            cand[v] = val.as_string()
        else:
            cand[v] = val.as_long()
    return cand


def try_z3_cfg_solve(
    d_old: LiftedCfgDetails, d_new: LiftedCfgDetails, all_vars: tuple[str, ...], dom: DomainAssumption,
) -> tuple[str, str, dict[str, Any] | None, bool]:
    """Attempt Z3 equivalence/counterexample check on CFG paths."""
    if d_old.plan.bounded_by_loop_cap or d_new.plan.bounded_by_loop_cap or d_old.has_implicit_try_catch or d_new.has_implicit_try_catch:
        return "NONE", "", None, False
    if _has_z3_incompatible_nodes(d_old, d_new):
        return "NONE", "", None, False
    try:
        import z3
    except ImportError:
        return "NONE", "", None, False

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 3000)
    z3_vars = build_z3_vars(all_vars, dom, z3, solver, ctx=ctx)
    if z3_vars is None:
        return "NONE", "", None, False
    exc_tags: dict[tuple[str, str], int] = {}
    try:
        tag_o, val_o, rk_o = _fold_branches_to_z3(d_old.terminal_branches, exc_tags, z3_vars, z3, ctx)
        tag_n, val_n, rk_n = _fold_branches_to_z3(d_new.terminal_branches, exc_tags, z3_vars, z3, ctx)
        if rk_o != rk_n:
            return "NONE", "", None, False
        solver.add(z3.Or(tag_o != tag_n, z3.And(tag_o == 0, val_o != val_n)))
        res = solver.check()
        if res == z3.unsat:
            return "EQUIVALENT", "Z3 proved CFG path outcomes identical across modelled domain.", None, True
        if res == z3.sat:
            return "CANDIDATE", "Z3 CFG solver found candidate distinguishing input.", _extract_z3_model(z3_vars, solver.model(), z3), False
    except Exception:
        return "NONE", "", None, False
    return "NONE", "", None, False
