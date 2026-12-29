"""Shared data models, signals, and AST expression helpers for CFG lifting."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass
from typing import Any

from tracelens.semantic.grammar import UnsupportedConstructError
from tracelens.semantic.solver import eval_python_ast

SUPPORTED_EXCEPTION_TYPES: frozenset[str] = frozenset(
    {
        "Exception", "ValueError", "TypeError", "ZeroDivisionError",
        "KeyError", "IndexError", "RuntimeError", "AssertionError",
        "LookupError", "ArithmeticError",
    }
)

ALLOWED_DECORATORS: frozenset[str] = frozenset({"staticmethod", "classmethod", "property"})


@dataclass(frozen=True)
class CfgPathOutcome:
    """Single symbolic CFG execution path guard and outcome."""

    guard_src: str
    outcome_kind: str  # "return" | "raise"
    value_or_exc_src: str
    exc_type: str | None = None


@dataclass(frozen=True)
class CfgComparisonPlan:
    """Structured CFG path summary for a lifted function or method."""

    name: str
    params: tuple[str, ...]
    paths: tuple[CfgPathOutcome, ...]
    bounded_by_loop_cap: bool
    loop_bound_proven: bool
    uses_str_or_container: bool
    is_method: bool = False
    exceptions_modelled: bool = False
    self_attrs: tuple[str, ...] = ()


class ReturnSignal(BaseException):
    """Internal control-flow signal for return statements in AST evaluation."""

    def __init__(self, value: Any) -> None:
        self.value = value


class BreakSignal(BaseException):
    """Internal control-flow signal for break statements in AST evaluation."""


class ContinueSignal(BaseException):
    """Internal control-flow signal for continue statements in AST evaluation."""


class LoopCapSignal(BaseException):
    """Internal control-flow signal when loop iteration budget is exceeded."""


@dataclass
class BranchState:
    """Symbolic execution branch state during CFG lifting."""

    guard: ast.expr | None
    env: dict[str, ast.expr]
    status: str = "normal"  # "normal" | "return" | "raise" | "break" | "continue"
    outcome_expr: ast.expr | None = None
    exc_type: str | None = None
    active_exc: tuple[str, ast.expr] | None = None


@dataclass
class ExtractedFunc:
    """Normalized FunctionDef and metadata extracted from function or class source."""

    fn_node: ast.FunctionDef
    name: str
    params: tuple[str, ...]
    is_method: bool
    self_attrs: tuple[str, ...]
    dec_names: tuple[str, ...] = ()
    defaults: tuple[str | None, ...] = ()


@dataclass
class LiftedCfgDetails:
    """Detailed CFG lift output used by comparison and Z3 solving."""

    plan: CfgComparisonPlan
    extracted: ExtractedFunc
    terminal_branches: tuple[BranchState, ...]
    int_constants: tuple[int, ...]
    str_constants: tuple[str, ...]
    has_implicit_try_catch: bool


def and_expr(a: ast.expr | None, b: ast.expr | None) -> ast.expr | None:
    """Conjoin two optional AST guard expressions."""
    if a is None:
        return copy.deepcopy(b)
    if b is None:
        return copy.deepcopy(a)
    return ast.BoolOp(op=ast.And(), values=[copy.deepcopy(a), copy.deepcopy(b)])


def not_expr(e: ast.expr) -> ast.expr:
    """Negate an AST expression."""
    return ast.UnaryOp(op=ast.Not(), operand=copy.deepcopy(e))


def subst_expr(node: ast.AST, env: dict[str, ast.expr]) -> ast.expr:
    """Substitute Load-context variable names in `node` using `env`."""
    class _Sub(ast.NodeTransformer):
        def visit_Name(self, n: ast.Name) -> ast.AST:
            if isinstance(n.ctx, ast.Load) and n.id in env:
                return copy.deepcopy(env[n.id])
            return n

    res = _Sub().visit(copy.deepcopy(node))
    ast.fix_missing_locations(res)
    return res  # type: ignore[return-value]


def try_const_eval(expr: ast.expr, env: dict[str, ast.expr]) -> tuple[bool, Any]:
    """Evaluate expr if it contains no free Name nodes after substitution."""
    sub = subst_expr(expr, env)
    if any(isinstance(n, ast.Name) for n in ast.walk(sub)):
        return False, None
    return eval_python_ast(ast.Expression(body=sub), {})


def handler_exc_names(handler: ast.ExceptHandler) -> tuple[str, ...]:
    """Extract supported exception type names from an ExceptHandler."""
    if handler.type is None:
        return ("Exception",)
    if isinstance(handler.type, ast.Name):
        if handler.type.id not in SUPPORTED_EXCEPTION_TYPES:
            raise UnsupportedConstructError(f"Unsupported except type '{handler.type.id}'.")
        return (handler.type.id,)
    if isinstance(handler.type, ast.Tuple):
        names: list[str] = []
        for elt in handler.type.elts:
            if not isinstance(elt, ast.Name) or elt.id not in SUPPORTED_EXCEPTION_TYPES:
                raise UnsupportedConstructError("except tuple must contain supported exception names.")
            names.append(elt.id)
        return tuple(names)
    raise UnsupportedConstructError("Unsupported except handler type.")


def exc_matches_handler(exc_type: str, handler_types: tuple[str, ...]) -> bool:
    """Return True if `exc_type` is caught by any exception name in `handler_types`."""
    if "Exception" in handler_types or exc_type in handler_types:
        return True
    if exc_type in ("KeyError", "IndexError") and "LookupError" in handler_types:
        return True
    return exc_type == "ZeroDivisionError" and "ArithmeticError" in handler_types
