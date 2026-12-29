"""Extensible statement-lifter registry handlers and CFG plan builder."""

from __future__ import annotations

import ast
import copy
from typing import Any

import tracelens.semantic.cfg_lifter_stmt  # noqa: F401
from tracelens.contracts import DomainAssumption
from tracelens.semantic.cfg_extract import (
    extract_function_node,
    parse_raise_stmt,
    validate_cfg_expr,
)
from tracelens.semantic.cfg_loops import unroll_for, unroll_while
from tracelens.semantic.cfg_models import (
    BranchState,
    CfgComparisonPlan,
    CfgPathOutcome,
    ExtractedFunc,
    LiftedCfgDetails,
    and_expr,
    not_expr,
    subst_expr,
    try_const_eval,
)
from tracelens.semantic.cfg_registry import STMT_LIFT_REGISTRY, register_stmt_lifter
from tracelens.semantic.grammar import UnsupportedConstructError, is_str_container_enabled


class CfgLifter:
    """Symbolic CFG lifter delegating statement handling via STMT_LIFT_REGISTRY."""

    def __init__(self, extracted: ExtractedFunc, dom: DomainAssumption) -> None:
        self.extracted = extracted
        self.dom = dom
        self.max_iters = max(0, dom.max_loop_iterations)
        self.local_vars: set[str] = set(extracted.params) | set(extracted.self_attrs)
        self.uses_sc = is_str_container_enabled(dom)
        self.int_constants: set[int] = set()
        self.str_constants: set[str] = set()
        self.bounded_by_loop_cap = False
        self.loop_bound_proven = False
        self.saw_loop = False
        self.exceptions_modelled = False
        self.has_implicit_try_catch = False
        self.extra_try_paths: list[CfgPathOutcome] = []

    def check_expr(self, expr: ast.expr, allow_range: bool = False) -> None:
        u, ic, sc = validate_cfg_expr(expr, self.dom, self.local_vars, allow_range=allow_range)
        self.uses_sc = self.uses_sc or u
        self.int_constants |= ic
        self.str_constants |= sc

    def merge_normal_branches(self, branches: list[BranchState]) -> list[BranchState]:
        normals = [b for b in branches if b.status == "normal"]
        if len(normals) <= 12:
            return branches
        others = [b for b in branches if b.status != "normal"]
        all_keys = {k for b in normals for k in b.env}
        merged_env: dict[str, ast.expr] = {}
        for k in sorted(all_keys):
            acc: ast.expr = copy.deepcopy(normals[-1].env.get(k, ast.Name(id=k, ctx=ast.Load())))
            for b in reversed(normals[:-1]):
                val = copy.deepcopy(b.env.get(k, ast.Name(id=k, ctx=ast.Load())))
                if b.guard is not None and ast.dump(val) != ast.dump(acc):
                    acc = ast.IfExp(test=copy.deepcopy(b.guard), body=val, orelse=acc)
            merged_env[k] = acc
        merged_guard = (
            ast.BoolOp(op=ast.Or(), values=[copy.deepcopy(b.guard) for b in normals if b.guard is not None])
            if all(b.guard is not None for b in normals)
            else None
        )
        return [*others, BranchState(guard=merged_guard, env=merged_env, status="normal")]

    def lift_stmts(
        self, stmts: list[ast.stmt], branches: list[BranchState], in_loop: bool = False,
        in_except: bool = False, active_exc: tuple[str, ast.expr] | None = None,
    ) -> list[BranchState]:
        cur = list(branches)
        for st in stmts:
            normals = [b for b in cur if b.status == "normal"]
            finished = [b for b in cur if b.status != "normal"]
            if not normals:
                break
            handler = STMT_LIFT_REGISTRY.get(type(st))
            if handler is None:
                raise UnsupportedConstructError(f"Statement '{type(st).__name__}' is outside the CFG liftable subset.")
            cur = handler(self, st, normals, finished, in_loop=in_loop, in_except=in_except, active_exc=active_exc)
        return cur


@register_stmt_lifter(ast.Pass)
def _lift_pass(lifter: CfgLifter, st: ast.Pass, normals: list[BranchState], finished: list[BranchState], **_: Any) -> list[BranchState]:
    del lifter, st
    return [*finished, *normals]


@register_stmt_lifter(ast.Expr)
def _lift_expr(lifter: CfgLifter, st: ast.Expr, normals: list[BranchState], finished: list[BranchState], **_: Any) -> list[BranchState]:
    del lifter
    if isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
        return [*finished, *normals]
    raise UnsupportedConstructError("Bare expression statements are not supported.")


@register_stmt_lifter(ast.Return)
def _lift_return(lifter: CfgLifter, st: ast.Return, normals: list[BranchState], finished: list[BranchState], **_: Any) -> list[BranchState]:
    if st.value is not None:
        lifter.check_expr(st.value)
    next_b = [
        BranchState(guard=b.guard, env=b.env, status="return", outcome_expr=subst_expr(st.value, b.env) if st.value is not None else ast.Constant(value=None))
        for b in normals
    ]
    return [*finished, *next_b]


@register_stmt_lifter(ast.If)
def _lift_if(
    lifter: CfgLifter, st: ast.If, normals: list[BranchState], finished: list[BranchState],
    in_loop: bool = False, in_except: bool = False, active_exc: tuple[str, ast.expr] | None = None,
) -> list[BranchState]:
    lifter.check_expr(st.test)
    next_b: list[BranchState] = []
    for b in normals:
        test_sub = subst_expr(st.test, b.env)
        ok, val = try_const_eval(test_sub, {})
        if ok:
            sub = st.body if bool(val) else st.orelse
            next_b.extend(lifter.lift_stmts(sub, [b], in_loop=in_loop, in_except=in_except, active_exc=active_exc))
        else:
            then_b = BranchState(guard=and_expr(b.guard, test_sub), env=dict(b.env))
            else_b = BranchState(guard=and_expr(b.guard, not_expr(test_sub)), env=dict(b.env))
            next_b.extend(lifter.lift_stmts(st.body, [then_b], in_loop=in_loop, in_except=in_except, active_exc=active_exc))
            next_b.extend(lifter.lift_stmts(st.orelse, [else_b], in_loop=in_loop, in_except=in_except, active_exc=active_exc))
    return lifter.merge_normal_branches([*finished, *next_b])


@register_stmt_lifter(ast.Raise)
def _lift_raise(
    lifter: CfgLifter, st: ast.Raise, normals: list[BranchState], finished: list[BranchState],
    in_except: bool = False, active_exc: tuple[str, ast.expr] | None = None, **_: Any,
) -> list[BranchState]:
    exc_t, exc_expr = parse_raise_stmt(st, lifter.dom, lifter.local_vars)
    lifter.exceptions_modelled = True
    next_b: list[BranchState] = []
    for b in normals:
        if exc_t is None:
            if not in_except or active_exc is None:
                raise UnsupportedConstructError("Bare 'raise' is only valid inside an except handler.")
            rt, re_expr = active_exc
            next_b.append(BranchState(guard=b.guard, env=b.env, status="raise", outcome_expr=copy.deepcopy(re_expr), exc_type=rt))
        else:
            assert exc_expr is not None
            next_b.append(BranchState(guard=b.guard, env=b.env, status="raise", outcome_expr=subst_expr(exc_expr, b.env), exc_type=exc_t))
    return [*finished, *next_b]


@register_stmt_lifter(ast.Break)
def _lift_break(lifter: CfgLifter, st: ast.Break, normals: list[BranchState], finished: list[BranchState], in_loop: bool = False, **_: Any) -> list[BranchState]:
    del lifter, st
    if not in_loop:
        raise UnsupportedConstructError("'break' outside loop.")
    return [*finished, *[BranchState(guard=b.guard, env=b.env, status="break") for b in normals]]


@register_stmt_lifter(ast.Continue)
def _lift_continue(lifter: CfgLifter, st: ast.Continue, normals: list[BranchState], finished: list[BranchState], in_loop: bool = False, **_: Any) -> list[BranchState]:
    del lifter, st
    if not in_loop:
        raise UnsupportedConstructError("'continue' outside loop.")
    return [*finished, *[BranchState(guard=b.guard, env=b.env, status="continue") for b in normals]]


@register_stmt_lifter(ast.For)
def _lift_for(
    lifter: CfgLifter, st: ast.For, normals: list[BranchState], finished: list[BranchState],
    in_except: bool = False, active_exc: tuple[str, ast.expr] | None = None, **_: Any,
) -> list[BranchState]:
    lifter.saw_loop = True
    if not isinstance(st.target, ast.Name) or st.target.id.startswith("__"):
        raise UnsupportedConstructError("For-loop target must be a simple variable name.")
    lifter.local_vars.add(st.target.id)
    lifter.check_expr(st.iter, allow_range=True)
    next_b = [nb for b in normals for nb in unroll_for(lifter, st, st.target.id, b, in_except, active_exc)]
    return lifter.merge_normal_branches([*finished, *next_b])


@register_stmt_lifter(ast.While)
def _lift_while(
    lifter: CfgLifter, st: ast.While, normals: list[BranchState], finished: list[BranchState],
    in_except: bool = False, active_exc: tuple[str, ast.expr] | None = None, **_: Any,
) -> list[BranchState]:
    lifter.saw_loop = True
    lifter.check_expr(st.test)
    next_b = [nb for b in normals for nb in unroll_while(lifter, st, b, in_except, active_exc)]
    return lifter.merge_normal_branches([*finished, *next_b])


def lift_function_cfg_detailed(func_src: str, assumptions: DomainAssumption | None = None) -> LiftedCfgDetails:
    """Lift a Python function or method into detailed CFG path outcomes and constants."""
    dom = assumptions or DomainAssumption()
    extracted = extract_function_node(func_src)
    lifter = CfgLifter(extracted, dom)
    init_env = {p: ast.Name(id=p, ctx=ast.Load()) for p in (extracted.params + extracted.self_attrs)}
    raw_branches = lifter.lift_stmts(extracted.fn_node.body, [BranchState(guard=None, env=init_env)])
    paths, terminal_branches = [], []
    for b in raw_branches:
        tb = BranchState(guard=b.guard, env=b.env, status="return", outcome_expr=ast.Constant(value=None)) if b.status == "normal" else b
        terminal_branches.append(tb)
        g_ast = tb.guard if tb.guard is not None else ast.Constant(value=True)
        o_ast = tb.outcome_expr if tb.outcome_expr is not None else ast.Constant(value=None)
        ast.fix_missing_locations(g_ast)
        ast.fix_missing_locations(o_ast)
        paths.append(CfgPathOutcome(ast.unparse(g_ast), "raise" if tb.status == "raise" else "return", ast.unparse(o_ast), tb.exc_type))
    for ep in lifter.extra_try_paths:
        if ep not in paths:
            paths.append(ep)
    plan = CfgComparisonPlan(
        name=extracted.name, params=extracted.params, paths=tuple(paths),
        bounded_by_loop_cap=lifter.bounded_by_loop_cap,
        loop_bound_proven=lifter.saw_loop and lifter.loop_bound_proven and not lifter.bounded_by_loop_cap,
        uses_str_or_container=lifter.uses_sc, is_method=extracted.is_method,
        exceptions_modelled=lifter.exceptions_modelled, self_attrs=extracted.self_attrs,
    )
    return LiftedCfgDetails(plan, extracted, tuple(terminal_branches), tuple(sorted(lifter.int_constants)), tuple(sorted(lifter.str_constants)), lifter.has_implicit_try_catch)


def lift_function_cfg(func_src: str, assumptions: DomainAssumption | None = None) -> CfgComparisonPlan:
    """Lift a Python function or method to a CFG comparison plan."""
    return lift_function_cfg_detailed(func_src, assumptions=assumptions).plan
