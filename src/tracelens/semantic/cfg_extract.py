"""Function extraction, AST validation, and range/exception helpers for CFG lifting."""

from __future__ import annotations

import ast
import copy

from tracelens.contracts import DomainAssumption
from tracelens.semantic.cfg_models import (
    ALLOWED_DECORATORS,
    SUPPORTED_EXCEPTION_TYPES,
    ExtractedFunc,
    handler_exc_names,
)
from tracelens.semantic.grammar import (
    ExpressionSyntaxError,
    UnsupportedConstructError,
    is_str_container_enabled,
    validate_expr_node,
)


def _parse_single_fn_or_method(func_src: str) -> tuple[ast.FunctionDef, bool]:
    if not isinstance(func_src, str) or not func_src.strip():
        raise ExpressionSyntaxError("Function source must be a non-empty string.")
    try:
        mod = ast.parse(func_src)
    except SyntaxError as exc:
        raise ExpressionSyntaxError(f"Syntax error in function: {exc.msg} (line {exc.lineno})") from exc
    if len(mod.body) == 1 and isinstance(mod.body[0], ast.FunctionDef):
        return copy.deepcopy(mod.body[0]), False
    if len(mod.body) == 1 and isinstance(mod.body[0], ast.ClassDef):
        methods = [
            s for s in mod.body[0].body
            if not (isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str)))
        ]
        if len(methods) != 1 or not isinstance(methods[0], ast.FunctionDef):
            raise UnsupportedConstructError("ClassDef must contain a single method definition.")
        return copy.deepcopy(methods[0]), True
    raise UnsupportedConstructError("Expected a single FunctionDef or single-method ClassDef.")


def _check_no_yield_or_await(fn: ast.FunctionDef) -> None:
    for st in fn.body:
        stack: list[ast.AST] = [st]
        while stack:
            cur = stack.pop()
            if cur is not st and isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, (ast.Yield, ast.YieldFrom, ast.Await)):
                raise UnsupportedConstructError("Generator/coroutine functions (yield/await) are outside the CFG subset.")
            stack.extend(ast.iter_child_nodes(cur))


def _rewrite_self_attrs(fn: ast.FunctionDef, self_param: str) -> tuple[ast.FunctionDef, set[str]]:
    self_attrs: set[str] = set()

    class _SelfRewriter(ast.NodeTransformer):
        def visit_Call(self, node: ast.Call) -> ast.AST:
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == self_param:
                raise UnsupportedConstructError(f"Method call '{self_param}.{node.func.attr}()' is not supported.")
            return self.generic_visit(node)

        def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
            if isinstance(node.value, ast.Name) and node.value.id == self_param:
                if not isinstance(node.ctx, ast.Load):
                    raise UnsupportedConstructError(f"Mutating '{self_param}.{node.attr}' is not supported.")
                if node.attr.startswith("__"):
                    raise UnsupportedConstructError(f"Dunder attribute '{node.attr}' is not supported.")
                synth = f"{self_param}__{node.attr}"
                self_attrs.add(synth)
                return ast.Name(id=synth, ctx=ast.Load())
            return self.generic_visit(node)

    rewritten = _SelfRewriter().visit(fn)
    ast.fix_missing_locations(rewritten)
    return rewritten, self_attrs


def extract_function_node(func_src: str) -> ExtractedFunc:
    """Parse a FunctionDef or ClassDef-wrapped method and rewrite self.attr reads."""
    fn, in_class = _parse_single_fn_or_method(func_src)
    dec_names: list[str] = []
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Name) and dec.id in ALLOWED_DECORATORS:
            dec_names.append(dec.id)
        else:
            raise UnsupportedConstructError(f"Unsupported decorator: {ast.unparse(dec)}")
    _check_no_yield_or_await(fn)
    if fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs:
        raise UnsupportedConstructError("Variadic or keyword-only parameters are not supported.")

    raw_params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    n_defs = len(fn.args.defaults)
    raw_defaults: tuple[str | None, ...] = (None,) * (len(raw_params) - n_defs) + tuple(ast.unparse(d) for d in fn.args.defaults)
    is_method = "staticmethod" not in dec_names and bool(raw_params) and (in_class or raw_params[0] in ("self", "cls"))
    self_param = raw_params[0] if is_method else None
    params = tuple(raw_params[1:]) if is_method else tuple(raw_params)
    defaults = raw_defaults[1:] if is_method else raw_defaults
    self_attrs: set[str] = set()
    if self_param is not None:
        fn, self_attrs = _rewrite_self_attrs(fn, self_param)
    return ExtractedFunc(fn, fn.name, params, is_method, tuple(sorted(self_attrs)), tuple(dec_names), defaults)


def validate_cfg_expr(
    expr: ast.expr, dom: DomainAssumption, local_vars: set[str], allow_range: bool = False,
) -> tuple[bool, set[int], set[str]]:
    """Validate an expression node in CFG context; returns (uses_sc, int_consts, str_consts)."""
    del local_vars
    if allow_range and isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "range":
        if expr.keywords or any(isinstance(a, ast.Starred) for a in expr.args) or not (1 <= len(expr.args) <= 3):
            raise UnsupportedConstructError("range() requires 1 to 3 positional arguments.")
        uses_sc, ints, strs = False, set(), set()
        for arg in expr.args:
            u, ic, sc = validate_cfg_expr(arg, dom, set(), allow_range=False)
            uses_sc, ints, strs = uses_sc or u, ints | ic, strs | sc
        return uses_sc, ints, strs
    val = validate_expr_node(ast.Expression(body=copy.deepcopy(expr)), assumptions=dom)
    return val.uses_str_or_container, set(val.int_constants), set(val.str_constants)


def parse_raise_stmt(stmt: ast.Raise, dom: DomainAssumption, local_vars: set[str]) -> tuple[str | None, ast.expr | None]:
    """Validate ast.Raise and return (exc_type_name_or_None_for_bare, exc_expr_or_None)."""
    if not dom.allow_exceptions:
        raise UnsupportedConstructError("raise statements are disabled when allow_exceptions=False.")
    if stmt.cause is not None:
        raise UnsupportedConstructError("raise ... from ... is not supported.")
    if stmt.exc is None:
        return None, None
    exc = stmt.exc
    if isinstance(exc, ast.Name):
        if exc.id not in SUPPORTED_EXCEPTION_TYPES:
            raise UnsupportedConstructError(f"Unsupported exception type '{exc.id}'.")
        return exc.id, copy.deepcopy(exc)
    if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name):
        if exc.func.id not in SUPPORTED_EXCEPTION_TYPES:
            raise UnsupportedConstructError(f"Unsupported exception type '{exc.func.id}'.")
        if exc.keywords or any(isinstance(a, ast.Starred) for a in exc.args):
            raise UnsupportedConstructError("Keyword/starred arguments in raise are not supported.")
        for arg in exc.args:
            if not (isinstance(arg, ast.Constant) and isinstance(arg.value, str)):
                validate_cfg_expr(arg, dom, local_vars)
        return exc.func.id, copy.deepcopy(exc)
    raise UnsupportedConstructError("Unsupported raise expression form.")


def may_raise_implicit_exc(stmts: list[ast.stmt], handlers: list[ast.ExceptHandler], dom: DomainAssumption) -> bool:
    """Return True if stmts contain ops that can raise an exception caught by handlers."""
    caught = {name for h in handlers for name in handler_exc_names(h)}
    if not caught:
        return False
    catch_all = "Exception" in caught
    for st in stmts:
        for node in ast.walk(st):
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.FloorDiv, ast.Mod)):
                if catch_all or caught & {"ZeroDivisionError", "ArithmeticError", "TypeError"}:
                    return True
            if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
                if catch_all or caught & {"IndexError", "KeyError", "LookupError", "TypeError"}:
                    return True
            if isinstance(node, ast.Call) and not (isinstance(node.func, ast.Name) and node.func.id == "len"):
                if catch_all or "TypeError" in caught:
                    return True
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
                if (catch_all or "TypeError" in caught) and is_str_container_enabled(dom):
                    return True
    return False


def max_range_bound_from_assumptions(
    stop_expr: ast.expr, start_val: int, step_val: int, assumptions: DomainAssumption,
) -> int | None:
    """If int_bounds bounds stop_expr cleanly, return upper bound on range length."""
    if isinstance(stop_expr, ast.Constant) and type(stop_expr.value) is int:
        return len(range(start_val, stop_expr.value, step_val))
    if isinstance(stop_expr, ast.Name) and assumptions.int_bounds is not None and step_val > 0:
        _, hi = assumptions.int_bounds
        return 0 if hi <= start_val else (hi - start_val + step_val - 1) // step_val
    return None
