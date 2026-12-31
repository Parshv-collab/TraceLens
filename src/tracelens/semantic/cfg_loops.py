"""Bounded loop unrolling helpers for CFG lifting."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.semantic.cfg_extract import max_range_bound_from_assumptions
from tracelens.semantic.cfg_models import BranchState, and_expr, not_expr, subst_expr, try_const_eval
from tracelens.semantic.grammar import UnsupportedConstructError
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.solver import ast_to_z3, build_z3_vars


def finalize_loop_branches(
    lifter: Any, st: ast.For | ast.While, active: list[BranchState], exited: list[BranchState],
    in_except: bool, active_exc: tuple[str, ast.expr] | None,
) -> list[BranchState]:
    """Finalize loop exit, break, and orelse branches."""
    completed_normal = [b for b in exited if b.status == "normal"] + active
    break_exits = [BranchState(guard=b.guard, env=b.env, status="normal") for b in exited if b.status == "break_exit"]
    terminating = [b for b in exited if b.status in ("return", "raise")]
    if st.orelse and completed_normal:
        completed_normal = lifter.lift_stmts(st.orelse, completed_normal, in_loop=False, in_except=in_except, active_exc=active_exc)
    return [*terminating, *completed_normal, *break_exits]


def _step_loop_body(
    lifter: Any, body: list[ast.stmt], body_in: BranchState, in_except: bool,
    active_exc: tuple[str, ast.expr] | None, next_active: list[BranchState], exited: list[BranchState],
) -> None:
    for rb in lifter.lift_stmts(body, [body_in], in_loop=True, in_except=in_except, active_exc=active_exc):
        if rb.status in ("normal", "continue"):
            next_active.append(BranchState(guard=rb.guard, env=rb.env, status="normal"))
        elif rb.status == "break":
            exited.append(BranchState(guard=rb.guard, env=rb.env, status="break_exit"))
        else:
            exited.append(rb)


def unroll_static_sequence(
    lifter: Any, st: ast.For, target_id: str, elts: list[ast.expr], branch: BranchState,
    in_except: bool, active_exc: tuple[str, ast.expr] | None,
) -> list[BranchState]:
    """Unroll a for-loop over a statically known sequence of AST elements."""
    active, exited = [branch], []
    for elem in elts:
        if not active:
            break
        next_active: list[BranchState] = []
        for ab in active:
            body_env = dict(ab.env)
            body_env[target_id] = copy.deepcopy(elem)
            _step_loop_body(lifter, st.body, BranchState(guard=ab.guard, env=body_env), in_except, active_exc, next_active, exited)
        active = lifter.merge_normal_branches(next_active)
    return finalize_loop_branches(lifter, st, active, exited, in_except, active_exc)


def _resolve_symbolic_range(lifter: Any, iter_sub: ast.Call) -> tuple[ast.expr, ast.expr, int, int]:
    if len(iter_sub.args) == 1:
        start_expr: ast.expr = ast.Constant(value=0)
        stop_expr, step_val, start_val = iter_sub.args[0], 1, 0
    elif len(iter_sub.args) == 2:
        start_expr, stop_expr, step_val = iter_sub.args[0], iter_sub.args[1], 1
        ok_s, sv = try_const_eval(start_expr, {})
        start_val = int(sv) if (ok_s and type(sv) is int) else None
    else:
        start_expr, stop_expr = iter_sub.args[0], iter_sub.args[1]
        ok_st, stv = try_const_eval(iter_sub.args[2], {})
        if not (ok_st and type(stv) is int and stv != 0):
            lifter.bounded_by_loop_cap = True
            raise UnsupportedConstructError("Symbolic range() step is not supported.")
        step_val = int(stv)
        ok_s, sv = try_const_eval(start_expr, {})
        start_val = int(sv) if (ok_s and type(sv) is int) else None
    proven_max = max_range_bound_from_assumptions(stop_expr, start_val, step_val, lifter.dom) if start_val is not None else None
    if proven_max is not None and proven_max <= lifter.max_iters:
        lifter.loop_bound_proven = True
        return start_expr, stop_expr, step_val, proven_max
    lifter.bounded_by_loop_cap = True
    return start_expr, stop_expr, step_val, lifter.max_iters


def _unroll_symbolic_range(
    lifter: Any, st: ast.For, target_id: str, iter_sub: ast.Call, branch: BranchState,
    in_except: bool, active_exc: tuple[str, ast.expr] | None,
) -> list[BranchState]:
    args_eval = [try_const_eval(a, {}) for a in iter_sub.args]
    if all(ok and type(v) is int for ok, v in args_eval):
        import itertools

        try:
            rng = range(*(int(v) for _, v in args_eval))
        except ValueError as exc:
            raise UnsupportedConstructError(f"Invalid range() arguments: {exc}") from exc
        try:
            n_iters = len(rng)
        except OverflowError:
            n_iters = lifter.max_iters + 1
        if n_iters <= lifter.max_iters:
            lifter.loop_bound_proven = True
            return unroll_static_sequence(lifter, st, target_id, [ast.Constant(value=x) for x in rng], branch, in_except, active_exc)
        lifter.bounded_by_loop_cap = True
        capped = list(itertools.islice(rng, lifter.max_iters))
        return unroll_static_sequence(lifter, st, target_id, [ast.Constant(value=x) for x in capped], branch, in_except, active_exc)
    start_expr, stop_expr, step_val, iters = _resolve_symbolic_range(lifter, iter_sub)
    active, exited = [branch], []
    for k in range(iters):
        if not active:
            break
        cur_val: ast.expr = ast.Constant(value=k) if (isinstance(start_expr, ast.Constant) and start_expr.value == 0 and step_val == 1) else ast.BinOp(left=copy.deepcopy(start_expr), op=ast.Add(), right=ast.Constant(value=k * step_val))
        step_cond = ast.Compare(left=copy.deepcopy(cur_val), ops=[ast.Lt() if step_val > 0 else ast.Gt()], comparators=[copy.deepcopy(stop_expr)])
        next_active: list[BranchState] = []
        for ab in active:
            exited.append(BranchState(guard=and_expr(ab.guard, not_expr(step_cond)), env=dict(ab.env), status="normal"))
            body_env = dict(ab.env)
            body_env[target_id] = copy.deepcopy(cur_val)
            _step_loop_body(lifter, st.body, BranchState(guard=and_expr(ab.guard, step_cond), env=body_env), in_except, active_exc, next_active, exited)
        active = lifter.merge_normal_branches(next_active)
    return finalize_loop_branches(lifter, st, active, exited, in_except, active_exc)


def unroll_for(
    lifter: Any, st: ast.For, target_id: str, branch: BranchState,
    in_except: bool, active_exc: tuple[str, ast.expr] | None,
) -> list[BranchState]:
    """Unroll an ast.For statement over range(), static sequences, or symbolic containers."""
    iter_sub = subst_expr(st.iter, branch.env)
    if isinstance(iter_sub, ast.Call) and isinstance(iter_sub.func, ast.Name) and iter_sub.func.id == "range":
        return _unroll_symbolic_range(lifter, st, target_id, iter_sub, branch, in_except, active_exc)
    if isinstance(iter_sub, (ast.List, ast.Tuple)):
        elts = iter_sub.elts
        if len(elts) <= lifter.max_iters:
            lifter.loop_bound_proven = True
            return unroll_static_sequence(lifter, st, target_id, elts, branch, in_except, active_exc)
        lifter.bounded_by_loop_cap = True
        return unroll_static_sequence(lifter, st, target_id, elts[: lifter.max_iters], branch, in_except, active_exc)
    if isinstance(iter_sub, ast.Constant) and isinstance(iter_sub.value, str):
        chars = [ast.Constant(value=ch) for ch in iter_sub.value]
        if len(chars) <= lifter.max_iters:
            lifter.loop_bound_proven = True
            return unroll_static_sequence(lifter, st, target_id, chars, branch, in_except, active_exc)
        lifter.bounded_by_loop_cap = True
        return unroll_static_sequence(lifter, st, target_id, chars[: lifter.max_iters], branch, in_except, active_exc)
    if not lifter.uses_sc:
        raise UnsupportedConstructError("Symbolic sequence iteration requires allow_str_container opt-in.")
    lifter.bounded_by_loop_cap = True
    active, exited = [branch], []
    len_call = ast.Call(func=ast.Name(id="len", ctx=ast.Load()), args=[copy.deepcopy(iter_sub)], keywords=[])
    for k in range(lifter.max_iters):
        if not active:
            break
        step_cond = ast.Compare(left=ast.Constant(value=k), ops=[ast.Lt()], comparators=[copy.deepcopy(len_call)])
        next_active: list[BranchState] = []
        for ab in active:
            exited.append(BranchState(guard=and_expr(ab.guard, not_expr(step_cond)), env=dict(ab.env), status="normal"))
            body_env = dict(ab.env)
            body_env[target_id] = ast.Subscript(value=copy.deepcopy(iter_sub), slice=ast.Constant(value=k), ctx=ast.Load())
            _step_loop_body(lifter, st.body, BranchState(guard=and_expr(ab.guard, step_cond), env=body_env), in_except, active_exc, next_active, exited)
        active = lifter.merge_normal_branches(next_active)
    return finalize_loop_branches(lifter, st, active, exited, in_except, active_exc)


def _is_while_cond_feasible(lifter: Any, guard: ast.expr | None, cond: ast.expr) -> bool:
    try:
        import z3
    except ImportError:
        return True
    all_params = tuple(dict.fromkeys([*lifter.extracted.params, *lifter.extracted.self_attrs]))
    if not all_params:
        return True
    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 1000)
    z3_vars = build_z3_vars(all_params, lifter.dom, z3, solver, ctx=ctx)
    if z3_vars is None:
        return True
    try:
        for expr in ([guard] if guard is not None else []) + [cond]:
            ze = ast_to_z3(normalize_expression(ast.Expression(body=copy.deepcopy(expr))), z3_vars, z3, ctx=ctx)
            solver.add(ze if z3.is_bool(ze) else (ze != z3.StringVal("", ctx=ctx) if z3.is_string(ze) else ze != 0))
        return solver.check() != z3.unsat
    except Exception:
        return True


def unroll_while(
    lifter: Any, st: ast.While, branch: BranchState, in_except: bool, active_exc: tuple[str, ast.expr] | None,
) -> list[BranchState]:
    """Unroll an ast.While statement up to max_loop_iterations."""
    active, exited, terminated_statically = [branch], [], False
    for _ in range(lifter.max_iters):
        if not active:
            terminated_statically = True
            break
        next_active: list[BranchState] = []
        for ab in active:
            cond_sub = subst_expr(st.test, ab.env)
            ok, val = try_const_eval(cond_sub, {})
            if ok and not bool(val):
                exited.append(BranchState(guard=ab.guard, env=dict(ab.env), status="normal"))
                continue
            body_in = BranchState(guard=ab.guard if ok else and_expr(ab.guard, cond_sub), env=dict(ab.env))
            if not ok:
                exited.append(BranchState(guard=and_expr(ab.guard, not_expr(cond_sub)), env=dict(ab.env), status="normal"))
            _step_loop_body(lifter, st.body, body_in, in_except, active_exc, next_active, exited)
        active = lifter.merge_normal_branches(next_active)
    if active:
        still_alive: list[BranchState] = []
        for ab in active:
            cond_sub = subst_expr(st.test, ab.env)
            ok, val = try_const_eval(cond_sub, {})
            if (ok and not bool(val)) or not _is_while_cond_feasible(lifter, ab.guard, cond_sub):
                exited.append(BranchState(guard=ab.guard, env=dict(ab.env), status="normal"))
            else:
                still_alive.append(ab)
        active = still_alive
    if active:
        lifter.bounded_by_loop_cap = True
    elif not terminated_statically:
        lifter.loop_bound_proven = True
    return finalize_loop_branches(lifter, st, active, exited, in_except, active_exc)
