"""Function-level CFG-to-symbolic lifting for pure Python functions."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass

from tracelens.contracts import DomainAssumption, SemanticVerdict, VerdictStatus
from tracelens.semantic.cfg import compare_functions_cfg
from tracelens.semantic.engine import compare_expressions, format_domain_summary, make_semantic_evidence_id


class UnsupportedFunctionError(ValueError):
    """Raised when a function uses constructs outside the pure liftable subset."""


@dataclass(frozen=True)
class LiftedFunction:
    """Pure symbolic expression representation of a Python function."""

    name: str
    params: tuple[str, ...]
    expression_src: str


def _subst(node: ast.AST, env: dict[str, ast.expr]) -> ast.expr:
    """Substitute variable loads in node with deep-copied AST expressions."""

    class _Subst(ast.NodeTransformer):
        def visit_Name(self, n: ast.Name) -> ast.AST:
            if isinstance(n.ctx, ast.Load) and n.id in env:
                return copy.deepcopy(env[n.id])
            return n

    cloned = copy.deepcopy(node)
    res = _Subst().visit(cloned)
    ast.fix_missing_locations(res)
    return res  # type: ignore[return-value]


def _lift_stmts(
    stmts: list[ast.stmt],
    env: dict[str, ast.expr],
) -> tuple[ast.expr | None, dict[str, ast.expr]]:
    """Symbolically execute a list of statements, returning (return_expr_or_None, final_env)."""
    cur_env = dict(env)
    for idx, st in enumerate(stmts):
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Expr) and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
            # Ignore docstrings.
            continue
        if isinstance(st, ast.Return):
            val = st.value if st.value is not None else ast.Constant(value=None)
            return _subst(val, cur_env), cur_env
        if isinstance(st, ast.Assign):
            if len(st.targets) != 1 or not isinstance(st.targets[0], ast.Name):
                raise UnsupportedFunctionError("Only single-variable assignments are supported.")
            cur_env[st.targets[0].id] = _subst(st.value, cur_env)
        elif isinstance(st, ast.AnnAssign):
            if not isinstance(st.target, ast.Name) or st.value is None:
                raise UnsupportedFunctionError("Only simple annotated assignments with values are supported.")
            cur_env[st.target.id] = _subst(st.value, cur_env)
        elif isinstance(st, ast.AugAssign):
            if not isinstance(st.target, ast.Name):
                raise UnsupportedFunctionError("Only variable augmented assignments are supported.")
            lhs = cur_env.get(st.target.id, ast.Name(id=st.target.id, ctx=ast.Load()))
            rhs = _subst(st.value, cur_env)
            cur_env[st.target.id] = ast.BinOp(left=copy.deepcopy(lhs), op=st.op, right=rhs)
        elif isinstance(st, ast.If):
            test_expr = _subst(st.test, cur_env)
            then_ret, then_env = _lift_stmts(st.body, cur_env)
            else_ret, else_env = _lift_stmts(st.orelse, cur_env)
            rem = stmts[idx + 1 :]
            if then_ret is not None and else_ret is not None:
                return ast.IfExp(test=test_expr, body=then_ret, orelse=else_ret), cur_env
            if then_ret is not None and else_ret is None:
                if rem:
                    fall_ret, fall_env = _lift_stmts(rem, else_env)
                    if fall_ret is None:
                        fall_ret = ast.Constant(value=None)
                    return ast.IfExp(test=test_expr, body=then_ret, orelse=fall_ret), fall_env
                return ast.IfExp(test=test_expr, body=then_ret, orelse=ast.Constant(value=None)), else_env
            if then_ret is None and else_ret is not None:
                if rem:
                    fall_ret, fall_env = _lift_stmts(rem, then_env)
                    if fall_ret is None:
                        fall_ret = ast.Constant(value=None)
                    return ast.IfExp(test=test_expr, body=fall_ret, orelse=else_ret), fall_env
                return ast.IfExp(test=test_expr, body=ast.Constant(value=None), orelse=else_ret), then_env
            # Neither branch returned; merge env symbolically via IfExp for changed vars.
            merged: dict[str, ast.expr] = {}
            for k in set(then_env) | set(else_env):
                tv = then_env.get(k, ast.Name(id=k, ctx=ast.Load()))
                ev = else_env.get(k, ast.Name(id=k, ctx=ast.Load()))
                if ast.dump(tv) == ast.dump(ev):
                    merged[k] = tv
                else:
                    merged[k] = ast.IfExp(test=copy.deepcopy(test_expr), body=tv, orelse=ev)
            cur_env = merged
        else:
            raise UnsupportedFunctionError(
                f"Statement '{type(st).__name__}' is outside the pure liftable function subset."
            )
    return None, cur_env


def lift_function(func_src: str) -> LiftedFunction:
    """Lift a pure Python function definition into a single symbolic expression."""
    try:
        mod = ast.parse(func_src)
    except SyntaxError as exc:
        raise UnsupportedFunctionError(f"Syntax error: {exc.msg}") from exc

    if len(mod.body) != 1 or not isinstance(mod.body[0], ast.FunctionDef):
        raise UnsupportedFunctionError("Expected a single top-level FunctionDef.")
    fn = mod.body[0]
    if fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs:
        raise UnsupportedFunctionError("Variadic or keyword-only parameters are not supported.")

    params = tuple(a.arg for a in fn.args.posonlyargs + fn.args.args)
    init_env = {p: ast.Name(id=p, ctx=ast.Load()) for p in params}
    ret_expr, _ = _lift_stmts(fn.body, init_env)
    if ret_expr is None:
        ret_expr = ast.Constant(value=None)
    ast.fix_missing_locations(ret_expr)
    return LiftedFunction(name=fn.name, params=params, expression_src=ast.unparse(ret_expr))


def compare_functions(
    func_old_src: str,
    func_new_src: str,
    assumptions: DomainAssumption | None = None,
) -> SemanticVerdict:
    """Compare two Python functions/methods via pure lifting with CFG fallback."""
    dom = assumptions or DomainAssumption()
    try:
        l_old = lift_function(func_old_src)
        l_new = lift_function(func_new_src)
    except UnsupportedFunctionError:
        return compare_functions_cfg(func_old_src, func_new_src, assumptions=dom)

    if l_old.params != l_new.params:
        # Check if one or both are methods (e.g. self stripped in CFG mode) before failing.
        if (l_old.params and l_old.params[0] in ("self", "cls")) or (
            l_new.params and l_new.params[0] in ("self", "cls")
        ):
            return compare_functions_cfg(func_old_src, func_new_src, assumptions=dom)
        st = VerdictStatus.UNSUPPORTED
        return SemanticVerdict(
            expr_old=l_old.expression_src,
            expr_new=l_new.expression_src,
            status=st,
            reason=f"Parameter signatures differ: {l_old.params} vs {l_new.params}",
            assumptions=dom,
            domain_summary=format_domain_summary(dom),
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(l_old.expression_src, l_new.expression_src, st),
        )

    # Route class/instance methods (leading `self` or `cls`) through CFG so `self` is handled cleanly.
    if l_old.params and l_old.params[0] in ("self", "cls"):
        return compare_functions_cfg(func_old_src, func_new_src, assumptions=dom)

    verdict = compare_expressions(l_old.expression_src, l_new.expression_src, assumptions=dom)
    if verdict.status == VerdictStatus.UNSUPPORTED:
        return compare_functions_cfg(func_old_src, func_new_src, assumptions=dom)
    return verdict
