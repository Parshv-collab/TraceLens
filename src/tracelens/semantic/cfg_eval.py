"""Python-semantics AST function evaluator using STMT_EXEC_REGISTRY."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, field
from typing import Any

from tracelens.semantic.cfg_models import (
    BreakSignal,
    ContinueSignal,
    LoopCapSignal,
    ReturnSignal,
    exc_matches_handler,
    handler_exc_names,
)
from tracelens.semantic.cfg_registry import STMT_EXEC_REGISTRY, register_stmt_executor
from tracelens.semantic.solver import eval_python_ast

_EXC_MAP: dict[str, type[BaseException]] = {
    "Exception": Exception, "ValueError": ValueError, "TypeError": TypeError,
    "ZeroDivisionError": ZeroDivisionError, "KeyError": KeyError, "IndexError": IndexError,
    "AttributeError": AttributeError, "MemoryError": MemoryError, "RuntimeError": RuntimeError,
    "AssertionError": AssertionError, "LookupError": LookupError, "ArithmeticError": ArithmeticError,
}


@dataclass
class _ExecCtx:
    local_env: dict[str, Any]
    iter_budget: int
    hit_cap: bool = False
    explicit_exc_ids: set[int] = field(default_factory=set)

    def eval_expr(self, e: ast.expr) -> Any:
        ok, val = eval_python_ast(ast.Expression(body=e), self.local_env)
        if not ok:
            exc_name, _, msg = str(val).partition(": ")
            raise _EXC_MAP.get(exc_name, RuntimeError)(msg)
        return val

    def exec_stmts(self, stmts: list[ast.stmt], active_exc: BaseException | None = None) -> None:
        for st in stmts:
            handler = STMT_EXEC_REGISTRY.get(type(st))
            if handler is not None:
                handler(self, st, active_exc)


@register_stmt_executor(ast.Pass, ast.Expr)
def _exec_noop(ctx: _ExecCtx, st: ast.stmt, active_exc: BaseException | None) -> None:
    del ctx, st, active_exc


@register_stmt_executor(ast.Return)
def _exec_return(ctx: _ExecCtx, st: ast.Return, active_exc: BaseException | None) -> None:
    del active_exc
    raise ReturnSignal(ctx.eval_expr(st.value) if st.value is not None else None)


@register_stmt_executor(ast.Raise)
def _exec_raise(ctx: _ExecCtx, st: ast.Raise, active_exc: BaseException | None) -> None:
    if st.exc is None:
        if active_exc is None:
            raise RuntimeError("No active exception to re-raise")
        raise active_exc
    if isinstance(st.exc, ast.Name):
        exc = _EXC_MAP[st.exc.id]()
        ctx.explicit_exc_ids.add(id(exc))
        raise exc
    if isinstance(st.exc, ast.Call) and isinstance(st.exc.func, ast.Name):
        exc = _EXC_MAP[st.exc.func.id](*[ctx.eval_expr(a) for a in st.exc.args])
        ctx.explicit_exc_ids.add(id(exc))
        raise exc
    raise RuntimeError("Unsupported raise")


@register_stmt_executor(ast.Break)
def _exec_break(ctx: _ExecCtx, st: ast.Break, active_exc: BaseException | None) -> None:
    del ctx, st, active_exc
    raise BreakSignal()


@register_stmt_executor(ast.Continue)
def _exec_continue(ctx: _ExecCtx, st: ast.Continue, active_exc: BaseException | None) -> None:
    del ctx, st, active_exc
    raise ContinueSignal()


@register_stmt_executor(ast.Assign)
def _exec_assign(ctx: _ExecCtx, st: ast.Assign, active_exc: BaseException | None) -> None:
    del active_exc
    val, tgt = ctx.eval_expr(st.value), st.targets[0]
    if isinstance(tgt, ast.Name):
        ctx.local_env[tgt.id] = val
    elif isinstance(tgt, (ast.Tuple, ast.List)):
        seq = list(val)
        if len(seq) != len(tgt.elts):
            raise ValueError("not enough/too many values to unpack")
        for el, v_item in zip(tgt.elts, seq):
            assert isinstance(el, ast.Name)
            ctx.local_env[el.id] = v_item


@register_stmt_executor(ast.AnnAssign)
def _exec_ann_assign(ctx: _ExecCtx, st: ast.AnnAssign, active_exc: BaseException | None) -> None:
    del active_exc
    assert isinstance(st.target, ast.Name) and st.value is not None
    ctx.local_env[st.target.id] = ctx.eval_expr(st.value)


@register_stmt_executor(ast.AugAssign)
def _exec_aug_assign(ctx: _ExecCtx, st: ast.AugAssign, active_exc: BaseException | None) -> None:
    del active_exc
    assert isinstance(st.target, ast.Name)
    lhs, rhs = ctx.local_env[st.target.id], ctx.eval_expr(st.value)
    ops = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b, ast.FloorDiv: lambda a, b: a // b, ast.Mod: lambda a, b: a % b}
    if type(st.op) in ops:
        ctx.local_env[st.target.id] = ops[type(st.op)](lhs, rhs)


@register_stmt_executor(ast.If)
def _exec_if(ctx: _ExecCtx, st: ast.If, active_exc: BaseException | None) -> None:
    ctx.exec_stmts(st.body if ctx.eval_expr(st.test) else st.orelse, active_exc)


@register_stmt_executor(ast.Try)
def _exec_try(ctx: _ExecCtx, st: ast.Try, active_exc: BaseException | None) -> None:
    try:
        ctx.exec_stmts(st.body, active_exc)
    except (ReturnSignal, BreakSignal, ContinueSignal, LoopCapSignal):
        raise
    except BaseException as exc_obj:
        exc_tname = type(exc_obj).__name__
        matched = next((h for h in st.handlers if exc_matches_handler(exc_tname, handler_exc_names(h))), None)
        if matched is None:
            raise
        if matched.name:
            ctx.local_env[matched.name] = exc_obj
        try:
            ctx.exec_stmts(matched.body, exc_obj)
        finally:
            if matched.name and matched.name in ctx.local_env:
                del ctx.local_env[matched.name]
    else:
        ctx.exec_stmts(st.orelse, active_exc)
    finally:
        if st.finalbody:
            ctx.exec_stmts(st.finalbody, active_exc)


@register_stmt_executor(ast.For)
def _exec_for(ctx: _ExecCtx, st: ast.For, active_exc: BaseException | None) -> None:
    assert isinstance(st.target, ast.Name)
    it = range(*[ctx.eval_expr(a) for a in st.iter.args]) if (isinstance(st.iter, ast.Call) and isinstance(st.iter.func, ast.Name) and st.iter.func.id == "range") else ctx.eval_expr(st.iter)
    broke, steps = False, 0
    for item in it:
        steps += 1
        if steps > ctx.iter_budget:
            ctx.hit_cap = True
            raise LoopCapSignal()
        ctx.local_env[st.target.id] = item
        try:
            ctx.exec_stmts(st.body, active_exc)
        except ContinueSignal:
            continue
        except BreakSignal:
            broke = True
            break
    if not broke:
        ctx.exec_stmts(st.orelse, active_exc)


@register_stmt_executor(ast.While)
def _exec_while(ctx: _ExecCtx, st: ast.While, active_exc: BaseException | None) -> None:
    broke, steps = False, 0
    while ctx.eval_expr(st.test):
        steps += 1
        if steps > ctx.iter_budget:
            ctx.hit_cap = True
            raise LoopCapSignal()
        try:
            ctx.exec_stmts(st.body, active_exc)
        except ContinueSignal:
            continue
        except BreakSignal:
            broke = True
            break
    if not broke:
        ctx.exec_stmts(st.orelse, active_exc)


def eval_func_ast_with_provenance(
    fn_node: ast.FunctionDef, env: dict[str, Any], max_loop_iters: int,
) -> tuple[bool, Any, bool, bool]:
    """Execute FunctionDef returning (ok, value, hit_cap, exception_was_explicit_raise)."""
    ctx = _ExecCtx(local_env={k: copy.deepcopy(v) for k, v in env.items()}, iter_budget=max(max_loop_iters, 64))
    try:
        ctx.exec_stmts(fn_node.body)
        return True, None, ctx.hit_cap, False
    except ReturnSignal as ret:
        return True, ret.value, ctx.hit_cap, False
    except LoopCapSignal:
        return False, "LoopCapExceeded", True, False
    except BaseException as exc:
        return False, f"{type(exc).__name__}: {exc}", ctx.hit_cap, id(exc) in ctx.explicit_exc_ids


def eval_func_ast(fn_node: ast.FunctionDef, env: dict[str, Any], max_loop_iters: int) -> tuple[bool, Any, bool]:
    """Execute a validated FunctionDef with exact Python semantics."""
    ok, val, cap, _explicit = eval_func_ast_with_provenance(fn_node, env, max_loop_iters)
    return ok, val, cap
