"""Statement-lifter handlers for assignments and try/except/finally blocks."""

from __future__ import annotations

import ast
import copy
from typing import Any

from tracelens.semantic.cfg_extract import may_raise_implicit_exc
from tracelens.semantic.cfg_models import (
    BranchState,
    CfgPathOutcome,
    exc_matches_handler,
    handler_exc_names,
    subst_expr,
)
from tracelens.semantic.cfg_registry import register_stmt_lifter
from tracelens.semantic.grammar import UnsupportedConstructError


def _all_int_safe(expr: ast.expr, var_types: dict[str, str]) -> bool:
    for n in ast.walk(expr):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            if var_types.get(n.id) not in ("int", "bool"):
                return False
        elif isinstance(n, ast.Constant) and type(n.value) not in (int, bool):
            return False
    return True


def _has_implicit_exc_expr(expr: ast.expr, var_types: dict[str, str] | None = None) -> bool:
    vt = var_types or {}
    for n in ast.walk(expr):
        if isinstance(n, (ast.Call, ast.Subscript, ast.Attribute)):
            return True
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)):
            return True
        if isinstance(n, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops):
            return True
        if isinstance(n, (ast.Compare, ast.BinOp)) or (isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.UAdd, ast.USub, ast.Invert))):
            if not _all_int_safe(n, vt):
                return True
    return False


@register_stmt_lifter(ast.Assign)
def _lift_assign(lifter: Any, st: ast.Assign, normals: list[BranchState], finished: list[BranchState], **_: Any) -> list[BranchState]:
    lifter.check_expr(st.value)
    if _has_implicit_exc_expr(st.value, lifter.dom.var_types):
        lifter.has_implicit_try_catch = True
    if len(st.targets) != 1:
        raise UnsupportedConstructError("Chained assignments (a = b = ...) are not supported.")
    tgt = st.targets[0]
    next_b: list[BranchState] = []
    if isinstance(tgt, ast.Name):
        if tgt.id.startswith("__"):
            raise UnsupportedConstructError(f"Dunder variable '{tgt.id}' is not supported.")
        lifter.local_vars.add(tgt.id)
        for b in normals:
            next_b.append(BranchState(guard=b.guard, env={**b.env, tgt.id: subst_expr(st.value, b.env)}))
        return [*finished, *next_b]
    if isinstance(tgt, (ast.Tuple, ast.List)):
        if not all(isinstance(el, ast.Name) and not el.id.startswith("__") for el in tgt.elts):
            raise UnsupportedConstructError("Only simple name targets in tuple unpacking are supported.")
        names = [el.id for el in tgt.elts if isinstance(el, ast.Name)]
        lifter.local_vars.update(names)
        for b in normals:
            rhs, ne = subst_expr(st.value, b.env), dict(b.env)
            if isinstance(rhs, (ast.Tuple, ast.List)) and len(rhs.elts) == len(names):
                for nm, el in zip(names, rhs.elts):
                    ne[nm] = el
            elif lifter.uses_sc:
                for idx_el, nm in enumerate(names):
                    ne[nm] = ast.Subscript(value=copy.deepcopy(rhs), slice=ast.Constant(value=idx_el), ctx=ast.Load())
            else:
                raise UnsupportedConstructError("Tuple unpacking of non-literal requires str/container opt-in.")
            next_b.append(BranchState(guard=b.guard, env=ne))
        return [*finished, *next_b]
    raise UnsupportedConstructError("Only variable or simple tuple assignments are supported.")


@register_stmt_lifter(ast.AnnAssign)
def _lift_ann_assign(lifter: Any, st: ast.AnnAssign, normals: list[BranchState], finished: list[BranchState], **_: Any) -> list[BranchState]:
    if not isinstance(st.target, ast.Name) or st.value is None:
        raise UnsupportedConstructError("Only simple annotated assignments with values are supported.")
    lifter.check_expr(st.value)
    if _has_implicit_exc_expr(st.value, lifter.dom.var_types):
        lifter.has_implicit_try_catch = True
    lifter.local_vars.add(st.target.id)
    next_b = [BranchState(guard=b.guard, env={**b.env, st.target.id: subst_expr(st.value, b.env)}) for b in normals]
    return [*finished, *next_b]


@register_stmt_lifter(ast.AugAssign)
def _lift_aug_assign(lifter: Any, st: ast.AugAssign, normals: list[BranchState], finished: list[BranchState], **_: Any) -> list[BranchState]:
    if not isinstance(st.target, ast.Name):
        raise UnsupportedConstructError("Only variable augmented assignments are supported.")
    if type(st.op) not in (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod):
        raise UnsupportedConstructError(f"Unsupported AugAssign op '{type(st.op).__name__}'.")
    lifter.check_expr(st.value)
    if _has_implicit_exc_expr(st.value) or isinstance(st.op, (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)):
        lifter.has_implicit_try_catch = True
    next_b: list[BranchState] = []
    for b in normals:
        if st.target.id not in b.env:
            raise UnsupportedConstructError(f"Augmented assign to unbound '{st.target.id}'.")
        ne = dict(b.env)
        ne[st.target.id] = ast.BinOp(left=copy.deepcopy(ne[st.target.id]), op=st.op, right=subst_expr(st.value, b.env))
        next_b.append(BranchState(guard=b.guard, env=ne))
    return [*finished, *next_b]


def _record_implicit_try_handlers(
    lifter: Any, st: ast.Try, normals: list[BranchState],
    handler_specs: list[tuple[tuple[str, ...], ast.ExceptHandler]], in_loop: bool,
) -> None:
    if not may_raise_implicit_exc(st.body, st.handlers, lifter.dom):
        return
    lifter.has_implicit_try_catch = True
    for h_names, h in handler_specs:
        h_env = dict(normals[0].env)
        if h.name:
            lifter.local_vars.add(h.name)
            h_env[h.name] = ast.Constant(value=f"{h_names[0]}()")
        h_branches = lifter.lift_stmts(
            h.body, [BranchState(guard=ast.Constant(value=True), env=h_env)],
            in_loop=in_loop, in_except=True, active_exc=(h_names[0], ast.Name(id=h_names[0], ctx=ast.Load())),
        )
        for hb in h_branches:
            if hb.status in ("return", "raise"):
                val_src = ast.unparse(hb.outcome_expr) if hb.outcome_expr is not None else "None"
                lifter.extra_try_paths.append(
                    CfgPathOutcome(guard_src=f"caught({', '.join(h_names)})", outcome_kind=hb.status, value_or_exc_src=val_src, exc_type=hb.exc_type or h_names[0])
                )


def _apply_try_finally(
    lifter: Any, finalbody: list[ast.stmt], post_try: list[BranchState],
    in_loop: bool, in_except: bool, active_exc: tuple[str, ast.expr] | None,
) -> list[BranchState]:
    final_out: list[BranchState] = []
    for pb in post_try:
        if pb.status == "normal":
            final_out.extend(lifter.lift_stmts(finalbody, [pb], in_loop=in_loop, in_except=in_except, active_exc=active_exc))
            continue
        f_res = lifter.lift_stmts(finalbody, [BranchState(guard=pb.guard, env=dict(pb.env))], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
        for fb in f_res:
            final_out.append(BranchState(guard=fb.guard, env=fb.env, status=pb.status, outcome_expr=pb.outcome_expr, exc_type=pb.exc_type) if fb.status == "normal" else fb)
    return final_out


@register_stmt_lifter(ast.Try)
def _lift_try(
    lifter: Any, st: ast.Try, normals: list[BranchState], finished: list[BranchState],
    in_loop: bool = False, in_except: bool = False, active_exc: tuple[str, ast.expr] | None = None,
) -> list[BranchState]:
    if not lifter.dom.allow_exceptions:
        raise UnsupportedConstructError("try/except disabled when allow_exceptions=False.")
    lifter.exceptions_modelled = True
    handler_specs = [(handler_exc_names(h), h) for h in st.handlers]
    try_res = lifter.lift_stmts(st.body, normals, in_loop=in_loop, in_except=in_except, active_exc=active_exc)
    _record_implicit_try_handlers(lifter, st, normals, handler_specs, in_loop)
    post_try: list[BranchState] = []
    normal_after: list[BranchState] = []
    for b in try_res:
        if b.status == "normal":
            normal_after.append(b)
        elif b.status == "raise" and b.exc_type is not None:
            matched_h = next(((hn, h) for hn, h in handler_specs if exc_matches_handler(b.exc_type, hn)), None)
            if matched_h is None:
                post_try.append(b)
            else:
                _, h = matched_h
                h_env = {**b.env, h.name: copy.deepcopy(b.outcome_expr or ast.Constant(value=b.exc_type))} if h.name else dict(b.env)
                if h.name:
                    lifter.local_vars.add(h.name)
                post_try.extend(lifter.lift_stmts(h.body, [BranchState(guard=b.guard, env=h_env)], in_loop=in_loop, in_except=True, active_exc=(b.exc_type, copy.deepcopy(b.outcome_expr or ast.Name(id=b.exc_type, ctx=ast.Load())))))
        else:
            post_try.append(b)
    post_try.extend(lifter.lift_stmts(st.orelse, normal_after, in_loop=in_loop, in_except=in_except, active_exc=active_exc) if (normal_after and st.orelse) else normal_after)
    if st.finalbody:
        post_try = _apply_try_finally(lifter, st.finalbody, post_try, in_loop, in_except, active_exc)
    return lifter.merge_normal_branches([*finished, *post_try])
