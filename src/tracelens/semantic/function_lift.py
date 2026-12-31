"""Function-level CFG-to-symbolic lifting for pure Python functions."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, field, replace

from tracelens.contracts import DomainAssumption, SemanticVerdict, VerdictStatus
from tracelens.semantic.cfg import compare_functions_cfg
from tracelens.semantic.engine import compare_expressions, format_domain_summary, make_semantic_evidence_id


class UnsupportedFunctionError(ValueError):
    """Raised when a function uses constructs outside the pure liftable subset."""


_FALLTHROUGH_ID = "__tracelens_fallthrough__"


@dataclass(frozen=True)
class LiftedFunction:
    """Pure symbolic expression representation of a Python function."""

    name: str
    params: tuple[str, ...]
    defaults: tuple[str | None, ...]
    expression_src: str
    annotated_types: dict[str, str] = field(default_factory=dict)
    posonly_count: int = 0


def _contains_yield_or_await(stmts: list[ast.stmt]) -> bool:
    """Return True if stmts contain yield/yield from/await outside nested defs/classes."""
    for st in stmts:
        stack: list[ast.AST] = [st]
        while stack:
            cur = stack.pop()
            if cur is not st and isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, (ast.Yield, ast.YieldFrom, ast.Await)):
                return True
            stack.extend(ast.iter_child_nodes(cur))
    return False


def _expr_may_raise(node: ast.AST) -> bool:
    """Conservative check for expressions that can raise at runtime (call/attr/sub/cmp/unary/binop)."""
    for sub in ast.walk(node):
        if isinstance(sub, (ast.Call, ast.Subscript, ast.Attribute, ast.Compare)):
            return True
        if isinstance(sub, ast.UnaryOp) and isinstance(sub.op, (ast.UAdd, ast.USub, ast.Invert)):
            return True
        if isinstance(sub, ast.BinOp):
            return True
    return False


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


def _subst_fallthrough(node: ast.expr, replacement: ast.expr) -> ast.expr:
    """Replace _FALLTHROUGH_ID sentinel leaves inside node with replacement."""

    class _ReplaceFT(ast.NodeTransformer):
        def visit_Name(self, n: ast.Name) -> ast.AST:
            if isinstance(n.ctx, ast.Load) and n.id == _FALLTHROUGH_ID:
                return copy.deepcopy(replacement)
            return n

    res = _ReplaceFT().visit(copy.deepcopy(node))
    ast.fix_missing_locations(res)
    return res  # type: ignore[return-value]


def _has_fallthrough(node: ast.AST) -> bool:
    return any(isinstance(n, ast.Name) and n.id == _FALLTHROUGH_ID for n in ast.walk(node))


def _has_load(node: ast.AST, target_id: str) -> bool:
    return any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id == target_id for n in ast.walk(node))


def _stmt_outcome_for_target(st: ast.stmt, target_id: str) -> str:
    """Return 'read', 'killed', or 'pass' for how `st` treats `target_id`."""
    if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) and st.targets[0].id == target_id:
        return "read" if _has_load(st.value, target_id) else "killed"
    if isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name) and st.target.id == target_id and st.value is not None:
        return "read" if _has_load(st.value, target_id) else "killed"
    if isinstance(st, ast.If):
        if _has_load(st.test, target_id):
            return "read"
        b_res = _block_outcome_for_target(st.body, target_id)
        e_res = _block_outcome_for_target(st.orelse, target_id)
        if b_res == "read" or e_res == "read":
            return "read"
        if b_res == "killed" and e_res == "killed":
            return "killed"
        return "pass"
    return "read" if _has_load(st, target_id) else "pass"


def _block_outcome_for_target(stmts: list[ast.stmt], target_id: str) -> str:
    for st in stmts:
        res = _stmt_outcome_for_target(st, target_id)
        if res != "pass":
            return res
    return "pass"


def _ensure_raising_rhs_live(target_id: str, rhs: ast.expr, rem_stmts: list[ast.stmt]) -> None:
    """Raise UnsupportedFunctionError if a potentially-raising RHS is unused or overwritten."""
    if not _expr_may_raise(rhs):
        return
    if _block_outcome_for_target(rem_stmts, target_id) == "read":
        return
    raise UnsupportedFunctionError(
        f"Unused or overwritten potentially-raising assignment to '{target_id}' cannot be dropped."
    )


def _lift_stmts(
    stmts: list[ast.stmt],
    env: dict[str, ast.expr],
) -> tuple[ast.expr | None, dict[str, ast.expr]]:
    """Symbolically execute a list of statements, returning (return_expr_or_None, final_env)."""
    cur_env = dict(env)
    for idx, st in enumerate(stmts):
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Expr):
            if isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                # Ignore docstrings.
                continue
            if _expr_may_raise(st.value):
                raise UnsupportedFunctionError("Expression statement with potential exception is not pure-liftable.")
            continue
        if isinstance(st, ast.Return):
            val = st.value if st.value is not None else ast.Constant(value=None)
            return _subst(val, cur_env), cur_env
        if isinstance(st, ast.Assign):
            if len(st.targets) != 1 or not isinstance(st.targets[0], ast.Name):
                raise UnsupportedFunctionError("Only single-variable assignments are supported.")
            rhs = _subst(st.value, cur_env)
            _ensure_raising_rhs_live(st.targets[0].id, rhs, stmts[idx + 1 :])
            cur_env[st.targets[0].id] = rhs
        elif isinstance(st, ast.AnnAssign):
            if not isinstance(st.target, ast.Name) or st.value is None:
                raise UnsupportedFunctionError("Only simple annotated assignments with values are supported.")
            rhs = _subst(st.value, cur_env)
            _ensure_raising_rhs_live(st.target.id, rhs, stmts[idx + 1 :])
            cur_env[st.target.id] = rhs
        elif isinstance(st, ast.AugAssign):
            if not isinstance(st.target, ast.Name):
                raise UnsupportedFunctionError("Only variable augmented assignments are supported.")
            lhs = cur_env.get(st.target.id, ast.Name(id=st.target.id, ctx=ast.Load()))
            rhs = _subst(st.value, cur_env)
            combined = ast.BinOp(left=copy.deepcopy(lhs), op=st.op, right=rhs)
            _ensure_raising_rhs_live(st.target.id, combined, stmts[idx + 1 :])
            cur_env[st.target.id] = combined
        elif isinstance(st, ast.If):
            test_expr = _subst(st.test, cur_env)
            then_ret, then_env = _lift_stmts(st.body, cur_env)
            else_ret, else_env = _lift_stmts(st.orelse, cur_env)
            rem = stmts[idx + 1 :]

            # Preserve exact nested conditional fall-through semantics via _FALLTHROUGH_ID.
            if then_ret is not None and else_ret is not None and not _has_fallthrough(then_ret) and not _has_fallthrough(else_ret):
                return ast.IfExp(test=test_expr, body=then_ret, orelse=else_ret), cur_env

            if then_ret is not None or else_ret is not None:
                if rem:
                    fall_ret, fall_env = _lift_stmts(rem, cur_env)
                    fall_expr: ast.expr = fall_ret if fall_ret is not None else ast.Name(id=_FALLTHROUGH_ID, ctx=ast.Load())
                    t_branch = _subst_fallthrough(then_ret, fall_expr) if then_ret is not None else (
                        (_lift_stmts(rem, then_env)[0]) or ast.Name(id=_FALLTHROUGH_ID, ctx=ast.Load())
                    )
                    e_branch = _subst_fallthrough(else_ret, fall_expr) if else_ret is not None else (
                        (_lift_stmts(rem, else_env)[0]) or ast.Name(id=_FALLTHROUGH_ID, ctx=ast.Load())
                    )
                    return ast.IfExp(test=test_expr, body=t_branch, orelse=e_branch), fall_env

                t_branch = then_ret if then_ret is not None else ast.Name(id=_FALLTHROUGH_ID, ctx=ast.Load())
                e_branch = else_ret if else_ret is not None else ast.Name(id=_FALLTHROUGH_ID, ctx=ast.Load())
                return ast.IfExp(test=test_expr, body=t_branch, orelse=e_branch), cur_env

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
    if fn.decorator_list:
        raise UnsupportedFunctionError("Decorated functions are outside the pure liftable subset.")
    if _contains_yield_or_await(fn.body):
        raise UnsupportedFunctionError("Generator/coroutine functions (yield/await) are outside the pure liftable subset.")
    if fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs:
        raise UnsupportedFunctionError("Variadic or keyword-only parameters are not supported.")

    params = tuple(a.arg for a in fn.args.posonlyargs + fn.args.args)
    ann_types: dict[str, str] = {}
    for a in fn.args.posonlyargs + fn.args.args:
        if a.annotation is not None:
            ann_s = ast.unparse(a.annotation).strip()
            if ann_s in ("int", "bool", "str", "float", "None"):
                ann_types[a.arg] = "none" if ann_s == "None" else ann_s
    n_defs = len(fn.args.defaults)
    defaults: tuple[str | None, ...] = (None,) * (len(params) - n_defs) + tuple(
        ast.unparse(d) for d in fn.args.defaults
    )
    init_env = {p: ast.Name(id=p, ctx=ast.Load()) for p in params}
    ret_expr, _ = _lift_stmts(fn.body, init_env)
    if ret_expr is None:
        ret_expr = ast.Constant(value=None)
    else:
        ret_expr = _subst_fallthrough(ret_expr, ast.Constant(value=None))
    ast.fix_missing_locations(ret_expr)
    return LiftedFunction(
        name=fn.name, params=params, defaults=defaults, expression_src=ast.unparse(ret_expr),
        annotated_types=ann_types, posonly_count=len(fn.args.posonlyargs),
    )


def _tier2_fallback_if_enabled(
    func_old_src: str,
    func_new_src: str,
    verdict: SemanticVerdict,
    dom: DomainAssumption,
    allow_sandbox_fallback: bool,
    sandbox: object | None,
) -> SemanticVerdict:
    if not allow_sandbox_fallback or verdict.status != VerdictStatus.UNSUPPORTED:
        return verdict
    from tracelens.semantic.diff_runner import compare_callables_sandboxed, infer_primary_callable_name

    fn_name = infer_primary_callable_name(func_new_src) or infer_primary_callable_name(func_old_src)
    if not fn_name:
        return verdict
    return compare_callables_sandboxed(func_old_src, func_new_src, func_name=fn_name, assumptions=dom, sandbox=sandbox)  # type: ignore[arg-type]


def compare_functions(
    func_old_src: str,
    func_new_src: str,
    assumptions: DomainAssumption | None = None,
    *,
    allow_sandbox_fallback: bool = False,
    sandbox: object | None = None,
) -> SemanticVerdict:
    """Compare two Python functions/methods via pure lifting with CFG & optional sandboxed Tier 2 fallback."""
    dom = assumptions or DomainAssumption()
    try:
        l_old, l_new = lift_function(func_old_src), lift_function(func_new_src)
    except UnsupportedFunctionError:
        verdict = compare_functions_cfg(func_old_src, func_new_src, assumptions=dom)
        return _tier2_fallback_if_enabled(func_old_src, func_new_src, verdict, dom, allow_sandbox_fallback, sandbox)

    is_method_sig = (l_old.params and l_old.params[0] in ("self", "cls")) or (l_new.params and l_new.params[0] in ("self", "cls"))
    if (l_old.params != l_new.params and is_method_sig) or l_old.defaults != l_new.defaults or (l_old.params and l_old.params[0] in ("self", "cls")):
        verdict = compare_functions_cfg(func_old_src, func_new_src, assumptions=dom)
        return _tier2_fallback_if_enabled(func_old_src, func_new_src, verdict, dom, allow_sandbox_fallback, sandbox)
    if l_old.params != l_new.params or l_old.posonly_count != l_new.posonly_count:
        st = VerdictStatus.UNSUPPORTED
        reason = (
            f"Positional-only parameter boundary differs: {l_old.posonly_count} vs {l_new.posonly_count}"
            if l_old.posonly_count != l_new.posonly_count
            else f"Parameter signatures differ: {l_old.params} vs {l_new.params}"
        )
        verdict = SemanticVerdict(
            expr_old=l_old.expression_src, expr_new=l_new.expression_src, status=st, reason=reason,
            assumptions=dom, domain_summary=format_domain_summary(dom),
            exceptions_modelled=dom.allow_exceptions, evidence_id=make_semantic_evidence_id(l_old.expression_src, l_new.expression_src, st),
        )
        return _tier2_fallback_if_enabled(func_old_src, func_new_src, verdict, dom, allow_sandbox_fallback, sandbox)

    merged_types = {**l_old.annotated_types, **l_new.annotated_types, **dom.var_types}
    has_untyped = any(p not in merged_types for p in l_old.params)
    eff_dom = (
        replace(
            dom,
            var_types=merged_types,
            allow_str_container=dom.allow_str_container or ("str" in merged_types.values()) or has_untyped,
        )
        if (merged_types != dom.var_types or (has_untyped and not dom.allow_str_container))
        else dom
    )
    verdict = compare_expressions(l_old.expression_src, l_new.expression_src, assumptions=eff_dom)
    if verdict.status == VerdictStatus.UNSUPPORTED:
        verdict = compare_functions_cfg(func_old_src, func_new_src, assumptions=eff_dom)
    if verdict.status == VerdictStatus.DIFFERENT and verdict.verified_witness is not None:
        req_defs = {"int": 0, "bool": False, "str": "", "float": 0.0, "none": None}
        filled = dict(verdict.verified_witness)
        for p, df in zip(l_old.params, l_old.defaults):
            if df is None and p not in filled:
                filled[p] = req_defs.get(eff_dom.var_types.get(p, "int"), 0)
        if filled != verdict.verified_witness:
            verdict = replace(verdict, verified_witness=filled)
    return _tier2_fallback_if_enabled(func_old_src, func_new_src, verdict, eff_dom, allow_sandbox_fallback, sandbox)
