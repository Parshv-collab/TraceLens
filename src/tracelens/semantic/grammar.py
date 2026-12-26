"""Explicitly supported Python expression grammar for Area B."""

from __future__ import annotations

import ast
from dataclasses import dataclass

from tracelens.contracts import DomainAssumption

SUPPORTED_BINOPS = (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod)
SUPPORTED_UNARYOPS = (ast.UAdd, ast.USub, ast.Not)
SUPPORTED_BOOLOPS = (ast.And, ast.Or)
SUPPORTED_CMPOPS = (ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.Eq, ast.NotEq, ast.Is, ast.IsNot)
SUPPORTED_EXTENDED_CMPOPS = (*SUPPORTED_CMPOPS, ast.In, ast.NotIn)
SUPPORTED_STR_CONTAINER_METHODS: dict[str, tuple[int, int]] = {
    "startswith": (1, 1),
    "endswith": (1, 1),
    "strip": (0, 1),
    "lower": (0, 0),
    "upper": (0, 0),
    "get": (1, 2),
}
_STR_CONTAINER_VAR_TYPES = frozenset(
    {"str", "list_int", "tuple_int", "dict_str_int", "set_int", "list", "tuple", "dict", "set"}
)


class UnsupportedConstructError(ValueError):
    """Raised when an expression uses a construct outside the sound subset."""


class ExpressionSyntaxError(ValueError):
    """Raised when an expression cannot be parsed as a Python expression."""


@dataclass(frozen=True)
class ValidatedExpression:
    """Validated Python expression AST and extracted free variables."""

    source: str
    tree: ast.Expression
    free_vars: tuple[str, ...]
    int_constants: tuple[int, ...]
    str_constants: tuple[str, ...] = ()
    uses_str_or_container: bool = False


def is_str_container_enabled(assumptions: DomainAssumption | None = None) -> bool:
    """Return True if DomainAssumption explicitly opts into str/container semantics."""
    if assumptions is None:
        return False
    if assumptions.allow_str_container:
        return True
    md = (assumptions.modelled_domain or "").lower()
    if md != "int_bool_none" and ("str" in md or "container" in md):
        return True
    for vt in assumptions.var_types.values():
        if vt in _STR_CONTAINER_VAR_TYPES or vt.startswith(("list_", "tuple_", "dict_", "set_")):
            return True
    return False


def validate_expr_node(
    tree: ast.Expression,
    assumptions: DomainAssumption | None = None,
    source: str = "",
) -> ValidatedExpression:
    """Validate an already-parsed ast.Expression against the supported subset."""
    allow_sc = is_str_container_enabled(assumptions)
    free_vars: set[str] = set()
    int_constants: set[int] = set()
    str_constants: set[str] = set()
    uses_sc = False

    # Track Attribute nodes that are explicitly part of an allowed Call.func
    allowed_call_attrs: set[int] = set()
    allowed_call_names: set[int] = set()

    for node in ast.walk(tree):
        if allow_sc and isinstance(node, ast.Call):
            if node.keywords or any(isinstance(a, ast.Starred) for a in node.args):
                raise UnsupportedConstructError("Keyword or starred arguments are not supported.")
            if isinstance(node.func, ast.Name) and node.func.id == "len":
                if len(node.args) != 1:
                    raise UnsupportedConstructError("len() requires exactly 1 argument.")
                allowed_call_names.add(id(node.func))
                uses_sc = True
            elif isinstance(node.func, ast.Attribute):
                method = node.func.attr
                if method.startswith("__") or method not in SUPPORTED_STR_CONTAINER_METHODS:
                    raise UnsupportedConstructError(f"Method '{method}' is not supported.")
                min_a, max_a = SUPPORTED_STR_CONTAINER_METHODS[method]
                if not (min_a <= len(node.args) <= max_a):
                    raise UnsupportedConstructError(
                        f"Method '{method}' expects {min_a}..{max_a} arguments, got {len(node.args)}."
                    )
                allowed_call_attrs.add(id(node.func))
                uses_sc = True
            else:
                raise UnsupportedConstructError("Only len() and supported str/dict methods are allowed.")

    for node in ast.walk(tree):
        if isinstance(
            node,
            (
                ast.Expression,
                ast.Load,
                ast.IfExp,
                *SUPPORTED_BINOPS,
                *SUPPORTED_UNARYOPS,
                *SUPPORTED_BOOLOPS,
                *SUPPORTED_EXTENDED_CMPOPS,
            ),
        ):
            continue
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                raise UnsupportedConstructError("Only variable loads are supported.")
            if node.id.startswith("__"):
                raise UnsupportedConstructError(f"Dunder identifier '{node.id}' is not supported.")
            if id(node) not in allowed_call_names:
                free_vars.add(node.id)
        elif isinstance(node, ast.Constant):
            if node.value is None or isinstance(node.value, bool):
                continue
            if isinstance(node.value, int):
                int_constants.add(node.value)
                continue
            if allow_sc and isinstance(node.value, str):
                str_constants.add(node.value)
                uses_sc = True
                continue
            raise UnsupportedConstructError(
                f"Constant type '{type(node.value).__name__}' is outside the supported subset."
            )
        elif isinstance(node, ast.UnaryOp):
            if not isinstance(node.op, SUPPORTED_UNARYOPS):
                raise UnsupportedConstructError(
                    f"Unary operator '{type(node.op).__name__}' is not supported."
                )
        elif isinstance(node, ast.BinOp):
            if not isinstance(node.op, SUPPORTED_BINOPS):
                raise UnsupportedConstructError(
                    f"Binary operator '{type(node.op).__name__}' is not supported."
                )
        elif isinstance(node, ast.BoolOp):
            if not isinstance(node.op, SUPPORTED_BOOLOPS):
                raise UnsupportedConstructError(
                    f"Boolean operator '{type(node.op).__name__}' is not supported."
                )
        elif isinstance(node, ast.Compare):
            allowed_cmps = SUPPORTED_EXTENDED_CMPOPS if allow_sc else SUPPORTED_CMPOPS
            for op in node.ops:
                if not isinstance(op, allowed_cmps):
                    raise UnsupportedConstructError(
                        f"Comparison operator '{type(op).__name__}' is not supported."
                    )
                if isinstance(op, (ast.In, ast.NotIn)):
                    uses_sc = True
        elif allow_sc and isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            if isinstance(node, (ast.List, ast.Tuple)) and not isinstance(node.ctx, ast.Load):
                raise UnsupportedConstructError("Only load-context containers are supported.")
            uses_sc = True
        elif allow_sc and isinstance(node, ast.Dict):
            if any(k is None for k in node.keys):
                raise UnsupportedConstructError("Dict unpacking (**d) is not supported.")
            uses_sc = True
        elif allow_sc and isinstance(node, ast.Subscript):
            if not isinstance(node.ctx, ast.Load):
                raise UnsupportedConstructError("Only subscript reads are supported.")
            uses_sc = True
        elif allow_sc and isinstance(node, ast.Slice):
            uses_sc = True
        elif allow_sc and isinstance(node, ast.Call):
            uses_sc = True
        elif allow_sc and isinstance(node, ast.Attribute):
            if id(node) not in allowed_call_attrs:
                raise UnsupportedConstructError(
                    f"Bare attribute access '.{node.attr}' is outside the supported subset."
                )
        else:
            raise UnsupportedConstructError(
                f"AST construct '{type(node).__name__}' is outside the supported subset."
            )

    if assumptions is not None:
        for vt in assumptions.var_types.values():
            if vt in _STR_CONTAINER_VAR_TYPES or vt.startswith(("list_", "tuple_", "dict_", "set_")):
                uses_sc = True
                break

    src_text = source.strip() if source else ast.unparse(tree)
    return ValidatedExpression(
        source=src_text,
        tree=tree,
        free_vars=tuple(sorted(free_vars)),
        int_constants=tuple(sorted(int_constants)),
        str_constants=tuple(sorted(str_constants)),
        uses_str_or_container=uses_sc,
    )


def validate_expression(
    expr_src: str,
    assumptions: DomainAssumption | None = None,
) -> ValidatedExpression:
    """Parse and validate expr_src against the supported pure expression subset."""
    if not isinstance(expr_src, str) or not expr_src.strip():
        raise ExpressionSyntaxError("Expression must be a non-empty string.")
    try:
        tree = ast.parse(expr_src.strip(), mode="eval")
    except SyntaxError as exc:
        raise ExpressionSyntaxError(f"Syntax error in expression: {exc.msg} (col {exc.offset})") from exc
    return validate_expr_node(tree, assumptions=assumptions, source=expr_src.strip())
