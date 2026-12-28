"""Control-Flow Graph (CFG) symbolic lifting, exception-aware path analysis, and bounded loop verification."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass
import itertools
import random
from typing import Any

from tracelens.contracts import DomainAssumption, SemanticVerdict, VerdictStatus
from tracelens.semantic.engine import format_domain_summary, make_semantic_evidence_id
from tracelens.semantic.grammar import (
    ExpressionSyntaxError,
    UnsupportedConstructError,
    is_str_container_enabled,
    validate_expr_node,
)
from tracelens.semantic.normalize import normalize_expression
from tracelens.semantic.replay import replay_function_in_subprocess
from tracelens.semantic.solver import (
    ast_to_z3,
    build_z3_vars,
    candidate_values_for_var,
    eval_python_ast,
    outcomes_diverge,
)

SUPPORTED_EXCEPTION_TYPES: frozenset[str] = frozenset(
    {
        "Exception",
        "ValueError",
        "TypeError",
        "ZeroDivisionError",
        "KeyError",
        "IndexError",
        "RuntimeError",
        "AssertionError",
        "LookupError",
        "ArithmeticError",
    }
)

_ALLOWED_DECORATORS: frozenset[str] = frozenset({"staticmethod", "classmethod", "property"})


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


class _ReturnSignal(BaseException):
    def __init__(self, value: Any) -> None:
        self.value = value


class _BreakSignal(BaseException):
    pass


class _ContinueSignal(BaseException):
    pass


class _LoopCapSignal(BaseException):
    pass


@dataclass
class _BranchState:
    guard: ast.expr | None
    env: dict[str, ast.expr]
    status: str = "normal"  # "normal" | "return" | "raise" | "break" | "continue"
    outcome_expr: ast.expr | None = None
    exc_type: str | None = None
    active_exc: tuple[str, ast.expr] | None = None


@dataclass
class _ExtractedFunc:
    fn_node: ast.FunctionDef
    name: str
    params: tuple[str, ...]
    is_method: bool
    self_attrs: tuple[str, ...]
    dec_names: tuple[str, ...] = ()
    defaults: tuple[str | None, ...] = ()


def _and_expr(a: ast.expr | None, b: ast.expr | None) -> ast.expr | None:
    if a is None:
        return copy.deepcopy(b)
    if b is None:
        return copy.deepcopy(a)
    return ast.BoolOp(op=ast.And(), values=[copy.deepcopy(a), copy.deepcopy(b)])


def _not_expr(e: ast.expr) -> ast.expr:
    return ast.UnaryOp(op=ast.Not(), operand=copy.deepcopy(e))


def _subst_expr(node: ast.AST, env: dict[str, ast.expr]) -> ast.expr:
    class _Sub(ast.NodeTransformer):
        def visit_Name(self, n: ast.Name) -> ast.AST:
            if isinstance(n.ctx, ast.Load) and n.id in env:
                return copy.deepcopy(env[n.id])
            return n

    res = _Sub().visit(copy.deepcopy(node))
    ast.fix_missing_locations(res)
    return res  # type: ignore[return-value]


def _extract_function_node(func_src: str) -> _ExtractedFunc:
    """Parse a FunctionDef or ClassDef-wrapped method and rewrite self.attr reads."""
    if not isinstance(func_src, str) or not func_src.strip():
        raise ExpressionSyntaxError("Function source must be a non-empty string.")
    try:
        mod = ast.parse(func_src)
    except SyntaxError as exc:
        raise ExpressionSyntaxError(f"Syntax error in function: {exc.msg} (line {exc.lineno})") from exc

    in_class = False
    fn: ast.FunctionDef | None = None
    if len(mod.body) == 1 and isinstance(mod.body[0], ast.FunctionDef):
        fn = copy.deepcopy(mod.body[0])
    elif len(mod.body) == 1 and isinstance(mod.body[0], ast.ClassDef):
        in_class = True
        methods = [
            s
            for s in mod.body[0].body
            if not (isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str)))
        ]
        if len(methods) != 1 or not isinstance(methods[0], ast.FunctionDef):
            raise UnsupportedConstructError("ClassDef must contain a single method definition.")
        fn = copy.deepcopy(methods[0])
    else:
        raise UnsupportedConstructError("Expected a single FunctionDef or single-method ClassDef.")

    dec_names: list[str] = []
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Name) and dec.id in _ALLOWED_DECORATORS:
            dec_names.append(dec.id)
        else:
            raise UnsupportedConstructError(f"Unsupported decorator: {ast.unparse(dec)}")

    for st in fn.body:
        stack: list[ast.AST] = [st]
        while stack:
            cur = stack.pop()
            if cur is not st and isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(cur, (ast.Yield, ast.YieldFrom, ast.Await)):
                raise UnsupportedConstructError(
                    "Generator/coroutine functions (yield/await) are outside the CFG subset."
                )
            stack.extend(ast.iter_child_nodes(cur))

    if fn.args.vararg or fn.args.kwarg or fn.args.kwonlyargs:
        raise UnsupportedConstructError("Variadic or keyword-only parameters are not supported.")

    raw_params = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    n_defs = len(fn.args.defaults)
    raw_defaults: tuple[str | None, ...] = (None,) * (len(raw_params) - n_defs) + tuple(
        ast.unparse(d) for d in fn.args.defaults
    )
    is_staticmethod = "staticmethod" in dec_names
    is_method = False
    self_param: str | None = None
    if not is_staticmethod and raw_params and (in_class or raw_params[0] in ("self", "cls")):
        is_method = True
        self_param = raw_params[0]
        params = tuple(raw_params[1:])
        defaults = raw_defaults[1:]
    else:
        params = tuple(raw_params)
        defaults = raw_defaults

    self_attrs: set[str] = set()
    if self_param is not None:
        # Check for unsupported self mutations or self method calls, and rewrite self.attr loads.
        class _SelfRewriter(ast.NodeTransformer):
            def visit_Call(self, node: ast.Call) -> ast.AST:
                if (
                    isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == self_param
                ):
                    raise UnsupportedConstructError(
                        f"Method call '{self_param}.{node.func.attr}()' is not supported."
                    )
                return self.generic_visit(node)

            def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
                if isinstance(node.value, ast.Name) and node.value.id == self_param:
                    if not isinstance(node.ctx, ast.Load):
                        raise UnsupportedConstructError(
                            f"Mutating '{self_param}.{node.attr}' is not supported."
                        )
                    if node.attr.startswith("__"):
                        raise UnsupportedConstructError(f"Dunder attribute '{node.attr}' is not supported.")
                    synth = f"{self_param}__{node.attr}"
                    self_attrs.add(synth)
                    return ast.Name(id=synth, ctx=ast.Load())
                return self.generic_visit(node)

        fn = _SelfRewriter().visit(fn)
        ast.fix_missing_locations(fn)

    return _ExtractedFunc(
        fn_node=fn,
        name=fn.name,
        params=params,
        is_method=is_method,
        self_attrs=tuple(sorted(self_attrs)),
        dec_names=tuple(dec_names),
        defaults=defaults,
    )


def _validate_cfg_expr(
    expr: ast.expr,
    dom: DomainAssumption,
    local_vars: set[str],
    allow_range: bool = False,
) -> tuple[bool, set[int], set[str]]:
    """Validate an expression node in CFG context; returns (uses_sc, int_consts, str_consts)."""
    if allow_range and isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == "range":
        if expr.keywords or any(isinstance(a, ast.Starred) for a in expr.args) or not (1 <= len(expr.args) <= 3):
            raise UnsupportedConstructError("range() requires 1 to 3 positional arguments.")
        uses_sc = False
        ints: set[int] = set()
        strs: set[str] = set()
        for arg in expr.args:
            u, ic, sc = _validate_cfg_expr(arg, dom, local_vars, allow_range=False)
            uses_sc = uses_sc or u
            ints |= ic
            strs |= sc
        return uses_sc, ints, strs

    val = validate_expr_node(ast.Expression(body=copy.deepcopy(expr)), assumptions=dom)
    return val.uses_str_or_container, set(val.int_constants), set(val.str_constants)


def _parse_raise_stmt(
    stmt: ast.Raise,
    dom: DomainAssumption,
    local_vars: set[str],
) -> tuple[str | None, ast.expr | None]:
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
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                continue
            _validate_cfg_expr(arg, dom, local_vars)
        return exc.func.id, copy.deepcopy(exc)
    raise UnsupportedConstructError("Unsupported raise expression form.")


def _handler_exc_names(handler: ast.ExceptHandler) -> tuple[str, ...]:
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


def _exc_matches_handler(exc_type: str, handler_types: tuple[str, ...]) -> bool:
    if "Exception" in handler_types:
        return True
    if exc_type in handler_types:
        return True
    if exc_type in ("KeyError", "IndexError") and "LookupError" in handler_types:
        return True
    if exc_type == "ZeroDivisionError" and "ArithmeticError" in handler_types:
        return True
    return False


def _may_raise_implicit_exc(
    stmts: list[ast.stmt],
    handlers: list[ast.ExceptHandler],
    dom: DomainAssumption,
) -> bool:
    """Return True if stmts contain ops that can raise an exception caught by handlers."""
    caught: set[str] = set()
    for h in handlers:
        caught.update(_handler_exc_names(h))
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
            if isinstance(node, ast.Call) and not (
                isinstance(node.func, ast.Name) and node.func.id == "len"
            ):
                if catch_all or "TypeError" in caught:
                    return True
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult)):
                if (catch_all or "TypeError" in caught) and is_str_container_enabled(dom):
                    return True
    return False


def _try_const_eval(expr: ast.expr, env: dict[str, ast.expr]) -> tuple[bool, Any]:
    """Evaluate expr if it contains no free Name nodes (all folded to constants)."""
    sub = _subst_expr(expr, env)
    if any(isinstance(n, ast.Name) for n in ast.walk(sub)):
        return False, None
    return eval_python_ast(ast.Expression(body=sub), {})


def _max_range_bound_from_assumptions(
    stop_expr: ast.expr,
    start_val: int,
    step_val: int,
    assumptions: DomainAssumption,
) -> int | None:
    """If int_bounds bounds all vars in stop_expr cleanly, return upper bound on range length."""
    if isinstance(stop_expr, ast.Constant) and type(stop_expr.value) is int:
        return len(range(start_val, stop_expr.value, step_val))
    if isinstance(stop_expr, ast.Name) and assumptions.int_bounds is not None and step_val > 0:
        _, hi = assumptions.int_bounds
        if hi <= start_val:
            return 0
        return (hi - start_val + step_val - 1) // step_val
    return None


class _CfgLifter:
    def __init__(self, extracted: _ExtractedFunc, dom: DomainAssumption) -> None:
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

    def _check_expr(self, expr: ast.expr, allow_range: bool = False) -> None:
        u, ic, sc = _validate_cfg_expr(expr, self.dom, self.local_vars, allow_range=allow_range)
        self.uses_sc = self.uses_sc or u
        self.int_constants |= ic
        self.str_constants |= sc

    def _merge_normal_branches(self, branches: list[_BranchState]) -> list[_BranchState]:
        """Collapse excessive parallel 'normal' branches via IfExp to avoid path explosion."""
        normals = [b for b in branches if b.status == "normal"]
        if len(normals) <= 12:
            return branches
        others = [b for b in branches if b.status != "normal"]
        all_keys: set[str] = set()
        for b in normals:
            all_keys |= set(b.env)
        merged_env: dict[str, ast.expr] = {}
        for k in sorted(all_keys):
            acc: ast.expr = copy.deepcopy(normals[-1].env.get(k, ast.Name(id=k, ctx=ast.Load())))
            for b in reversed(normals[:-1]):
                val = copy.deepcopy(b.env.get(k, ast.Name(id=k, ctx=ast.Load())))
                if b.guard is not None and ast.dump(val) != ast.dump(acc):
                    acc = ast.IfExp(test=copy.deepcopy(b.guard), body=val, orelse=acc)
            merged_env[k] = acc
        # Guard is disjunction of normal guards (or None if any was unconditional)
        merged_guard: ast.expr | None = None
        if all(b.guard is not None for b in normals):
            merged_guard = ast.BoolOp(op=ast.Or(), values=[copy.deepcopy(b.guard) for b in normals if b.guard is not None])
        return [*others, _BranchState(guard=merged_guard, env=merged_env, status="normal")]

    def lift_stmts(
        self,
        stmts: list[ast.stmt],
        branches: list[_BranchState],
        in_loop: bool = False,
        in_except: bool = False,
        active_exc: tuple[str, ast.expr] | None = None,
    ) -> list[_BranchState]:
        cur = list(branches)
        for st in stmts:
            normals = [b for b in cur if b.status == "normal"]
            finished = [b for b in cur if b.status != "normal"]
            if not normals:
                break

            if isinstance(st, ast.Pass):
                continue
            if isinstance(st, ast.Expr):
                if isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                    continue
                raise UnsupportedConstructError("Bare expression statements are not supported.")

            if isinstance(st, ast.Return):
                if st.value is not None:
                    self._check_expr(st.value)
                next_branches: list[_BranchState] = []
                for b in normals:
                    val = _subst_expr(st.value, b.env) if st.value is not None else ast.Constant(value=None)
                    next_branches.append(
                        _BranchState(guard=b.guard, env=b.env, status="return", outcome_expr=val)
                    )
                cur = [*finished, *next_branches]
                continue

            if isinstance(st, ast.Assign):
                self._check_expr(st.value)
                if any(
                    isinstance(n, (ast.Call, ast.Subscript, ast.Attribute))
                    or (isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv, ast.Mod, ast.Pow)))
                    for n in ast.walk(st.value)
                ):
                    self.has_implicit_try_catch = True
                next_branches = []
                if len(st.targets) != 1:
                    raise UnsupportedConstructError("Chained assignments (a = b = ...) are not supported.")
                tgt = st.targets[0]
                if isinstance(tgt, ast.Name):
                    if tgt.id.startswith("__"):
                        raise UnsupportedConstructError(f"Dunder variable '{tgt.id}' is not supported.")
                    self.local_vars.add(tgt.id)
                    for b in normals:
                        ne = dict(b.env)
                        ne[tgt.id] = _subst_expr(st.value, b.env)
                        next_branches.append(_BranchState(guard=b.guard, env=ne))
                elif isinstance(tgt, (ast.Tuple, ast.List)):
                    if not all(isinstance(el, ast.Name) and not el.id.startswith("__") for el in tgt.elts):
                        raise UnsupportedConstructError("Only simple name targets in tuple unpacking are supported.")
                    names = [el.id for el in tgt.elts if isinstance(el, ast.Name)]
                    for nm in names:
                        self.local_vars.add(nm)
                    for b in normals:
                        rhs = _subst_expr(st.value, b.env)
                        ne = dict(b.env)
                        if isinstance(rhs, (ast.Tuple, ast.List)) and len(rhs.elts) == len(names):
                            for nm, el in zip(names, rhs.elts):
                                ne[nm] = el
                        elif self.uses_sc:
                            for idx_el, nm in enumerate(names):
                                ne[nm] = ast.Subscript(
                                    value=copy.deepcopy(rhs),
                                    slice=ast.Constant(value=idx_el),
                                    ctx=ast.Load(),
                                )
                        else:
                            raise UnsupportedConstructError(
                                "Tuple unpacking of non-literal requires str/container opt-in."
                            )
                        next_branches.append(_BranchState(guard=b.guard, env=ne))
                else:
                    raise UnsupportedConstructError("Only variable or simple tuple assignments are supported.")
                cur = [*finished, *next_branches]
                continue

            if isinstance(st, ast.AnnAssign):
                if not isinstance(st.target, ast.Name) or st.value is None:
                    raise UnsupportedConstructError("Only simple annotated assignments with values are supported.")
                self._check_expr(st.value)
                self.local_vars.add(st.target.id)
                next_branches = []
                for b in normals:
                    ne = dict(b.env)
                    ne[st.target.id] = _subst_expr(st.value, b.env)
                    next_branches.append(_BranchState(guard=b.guard, env=ne))
                cur = [*finished, *next_branches]
                continue

            if isinstance(st, ast.AugAssign):
                if not isinstance(st.target, ast.Name):
                    raise UnsupportedConstructError("Only variable augmented assignments are supported.")
                if type(st.op) not in (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod):
                    raise UnsupportedConstructError(f"Unsupported AugAssign op '{type(st.op).__name__}'.")
                self._check_expr(st.value)
                next_branches = []
                for b in normals:
                    if st.target.id not in b.env:
                        raise UnsupportedConstructError(f"Augmented assign to unbound '{st.target.id}'.")
                    ne = dict(b.env)
                    lhs = copy.deepcopy(ne[st.target.id])
                    rhs = _subst_expr(st.value, b.env)
                    ne[st.target.id] = ast.BinOp(left=lhs, op=st.op, right=rhs)
                    next_branches.append(_BranchState(guard=b.guard, env=ne))
                cur = [*finished, *next_branches]
                continue

            if isinstance(st, ast.If):
                self._check_expr(st.test)
                next_branches = []
                for b in normals:
                    test_sub = _subst_expr(st.test, b.env)
                    ok, val = _try_const_eval(test_sub, {})
                    if ok:
                        if bool(val):
                            next_branches.extend(
                                self.lift_stmts(st.body, [b], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                            )
                        else:
                            next_branches.extend(
                                self.lift_stmts(st.orelse, [b], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                            )
                    else:
                        then_b = _BranchState(guard=_and_expr(b.guard, test_sub), env=dict(b.env))
                        else_b = _BranchState(guard=_and_expr(b.guard, _not_expr(test_sub)), env=dict(b.env))
                        next_branches.extend(
                            self.lift_stmts(st.body, [then_b], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                        )
                        next_branches.extend(
                            self.lift_stmts(st.orelse, [else_b], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                        )
                cur = self._merge_normal_branches([*finished, *next_branches])
                continue

            if isinstance(st, ast.Raise):
                exc_t, exc_expr = _parse_raise_stmt(st, self.dom, self.local_vars)
                self.exceptions_modelled = True
                next_branches = []
                for b in normals:
                    if exc_t is None:
                        if not in_except or active_exc is None:
                            raise UnsupportedConstructError("Bare 'raise' is only valid inside an except handler.")
                        rt, re_expr = active_exc
                        next_branches.append(
                            _BranchState(
                                guard=b.guard,
                                env=b.env,
                                status="raise",
                                outcome_expr=copy.deepcopy(re_expr),
                                exc_type=rt,
                            )
                        )
                    else:
                        assert exc_expr is not None
                        sub_exc = _subst_expr(exc_expr, b.env)
                        next_branches.append(
                            _BranchState(
                                guard=b.guard,
                                env=b.env,
                                status="raise",
                                outcome_expr=sub_exc,
                                exc_type=exc_t,
                            )
                        )
                cur = [*finished, *next_branches]
                continue

            if isinstance(st, ast.Break):
                if not in_loop:
                    raise UnsupportedConstructError("'break' outside loop.")
                cur = [*finished, *[_BranchState(guard=b.guard, env=b.env, status="break") for b in normals]]
                continue

            if isinstance(st, ast.Continue):
                if not in_loop:
                    raise UnsupportedConstructError("'continue' outside loop.")
                cur = [*finished, *[_BranchState(guard=b.guard, env=b.env, status="continue") for b in normals]]
                continue

            if isinstance(st, ast.Try):
                if not self.dom.allow_exceptions:
                    raise UnsupportedConstructError("try/except disabled when allow_exceptions=False.")
                self.exceptions_modelled = True
                handler_specs = [(_handler_exc_names(h), h) for h in st.handlers]
                try_res = self.lift_stmts(st.body, normals, in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                if _may_raise_implicit_exc(st.body, st.handlers, self.dom):
                    self.has_implicit_try_catch = True
                    # Record handler outcomes in extra_try_paths so CfgComparisonPlan captures them
                    for h_names, h in handler_specs:
                        h_env = dict(normals[0].env)
                        if h.name:
                            self.local_vars.add(h.name)
                            h_env[h.name] = ast.Constant(value=f"{h_names[0]}()")
                        h_branches = self.lift_stmts(
                            h.body,
                            [_BranchState(guard=ast.Constant(value=True), env=h_env)],
                            in_loop=in_loop,
                            in_except=True,
                            active_exc=(h_names[0], ast.Name(id=h_names[0], ctx=ast.Load())),
                        )
                        for hb in h_branches:
                            if hb.status in ("return", "raise"):
                                val_src = ast.unparse(hb.outcome_expr) if hb.outcome_expr is not None else "None"
                                self.extra_try_paths.append(
                                    CfgPathOutcome(
                                        guard_src=f"caught({', '.join(h_names)})",
                                        outcome_kind=hb.status,
                                        value_or_exc_src=val_src,
                                        exc_type=hb.exc_type or h_names[0],
                                    )
                                )

                post_try: list[_BranchState] = []
                normal_after_try: list[_BranchState] = []
                for b in try_res:
                    if b.status == "normal":
                        normal_after_try.append(b)
                    elif b.status == "raise" and b.exc_type is not None:
                        matched = False
                        for h_names, h in handler_specs:
                            if _exc_matches_handler(b.exc_type, h_names):
                                matched = True
                                h_env = dict(b.env)
                                if h.name:
                                    self.local_vars.add(h.name)
                                    h_env[h.name] = copy.deepcopy(b.outcome_expr or ast.Constant(value=b.exc_type))
                                h_branch = _BranchState(guard=b.guard, env=h_env)
                                post_try.extend(
                                    self.lift_stmts(
                                        h.body,
                                        [h_branch],
                                        in_loop=in_loop,
                                        in_except=True,
                                        active_exc=(b.exc_type, copy.deepcopy(b.outcome_expr or ast.Name(id=b.exc_type, ctx=ast.Load()))),
                                    )
                                )
                                break
                        if not matched:
                            post_try.append(b)
                    else:
                        post_try.append(b)

                if normal_after_try and st.orelse:
                    post_try.extend(
                        self.lift_stmts(st.orelse, normal_after_try, in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                    )
                else:
                    post_try.extend(normal_after_try)

                if st.finalbody:
                    final_out: list[_BranchState] = []
                    for pb in post_try:
                        if pb.status == "normal":
                            final_out.extend(
                                self.lift_stmts(st.finalbody, [pb], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                            )
                        else:
                            probe = _BranchState(guard=pb.guard, env=dict(pb.env))
                            f_res = self.lift_stmts(st.finalbody, [probe], in_loop=in_loop, in_except=in_except, active_exc=active_exc)
                            for fb in f_res:
                                if fb.status == "normal":
                                    final_out.append(
                                        _BranchState(
                                            guard=fb.guard,
                                            env=fb.env,
                                            status=pb.status,
                                            outcome_expr=pb.outcome_expr,
                                            exc_type=pb.exc_type,
                                        )
                                    )
                                else:
                                    final_out.append(fb)
                    post_try = final_out

                cur = self._merge_normal_branches([*finished, *post_try])
                continue

            if isinstance(st, ast.For):
                self.saw_loop = True
                if not isinstance(st.target, ast.Name) or st.target.id.startswith("__"):
                    raise UnsupportedConstructError("For-loop target must be a simple variable name.")
                target_id = st.target.id
                self.local_vars.add(target_id)
                self._check_expr(st.iter, allow_range=True)
                next_branches = []
                for b in normals:
                    next_branches.extend(
                        self._unroll_for(st, target_id, b, in_except=in_except, active_exc=active_exc)
                    )
                cur = self._merge_normal_branches([*finished, *next_branches])
                continue

            if isinstance(st, ast.While):
                self.saw_loop = True
                self._check_expr(st.test)
                next_branches = []
                for b in normals:
                    next_branches.extend(
                        self._unroll_while(st, b, in_except=in_except, active_exc=active_exc)
                    )
                cur = self._merge_normal_branches([*finished, *next_branches])
                continue

            raise UnsupportedConstructError(
                f"Statement '{type(st).__name__}' is outside the CFG liftable subset."
            )
        return cur

    def _unroll_for(
        self,
        st: ast.For,
        target_id: str,
        branch: _BranchState,
        in_except: bool,
        active_exc: tuple[str, ast.expr] | None,
    ) -> list[_BranchState]:
        iter_sub = _subst_expr(st.iter, branch.env)

        # Case 1: range(...)
        if isinstance(iter_sub, ast.Call) and isinstance(iter_sub.func, ast.Name) and iter_sub.func.id == "range":
            args_eval = [_try_const_eval(a, {}) for a in iter_sub.args]
            if all(ok and type(v) is int for ok, v in args_eval):
                int_args = [int(v) for _, v in args_eval]
                seq = list(range(*int_args))
                if len(seq) <= self.max_iters:
                    self.loop_bound_proven = True
                    return self._unroll_static_sequence(st, target_id, [ast.Constant(value=x) for x in seq], branch, in_except, active_exc)
                self.bounded_by_loop_cap = True
                return self._unroll_static_sequence(
                    st, target_id, [ast.Constant(value=x) for x in seq[: self.max_iters]], branch, in_except, active_exc
                )

            # Symbolic range(...)
            if len(iter_sub.args) == 1:
                start_expr: ast.expr = ast.Constant(value=0)
                stop_expr = iter_sub.args[0]
                step_val = 1
                start_val: int | None = 0
            elif len(iter_sub.args) == 2:
                start_expr = iter_sub.args[0]
                stop_expr = iter_sub.args[1]
                step_val = 1
                ok_s, sv = _try_const_eval(start_expr, {})
                start_val = int(sv) if (ok_s and type(sv) is int) else None
            else:
                start_expr = iter_sub.args[0]
                stop_expr = iter_sub.args[1]
                ok_st, stv = _try_const_eval(iter_sub.args[2], {})
                if not (ok_st and type(stv) is int and stv != 0):
                    self.bounded_by_loop_cap = True
                    raise UnsupportedConstructError("Symbolic range() step is not supported.")
                step_val = int(stv)
                ok_s, sv = _try_const_eval(start_expr, {})
                start_val = int(sv) if (ok_s and type(sv) is int) else None

            proven_max = (
                _max_range_bound_from_assumptions(stop_expr, start_val, step_val, self.dom)
                if start_val is not None
                else None
            )
            if proven_max is not None and proven_max <= self.max_iters:
                iters = proven_max
                self.loop_bound_proven = True
            else:
                iters = self.max_iters
                self.bounded_by_loop_cap = True

            active: list[_BranchState] = [branch]
            exited: list[_BranchState] = []
            for k in range(iters):
                if not active:
                    break
                cur_val_expr: ast.expr = (
                    ast.Constant(value=k)
                    if (isinstance(start_expr, ast.Constant) and start_expr.value == 0 and step_val == 1)
                    else ast.BinOp(
                        left=copy.deepcopy(start_expr),
                        op=ast.Add(),
                        right=ast.Constant(value=k * step_val),
                    )
                )
                cmp_op: ast.cmpop = ast.Lt() if step_val > 0 else ast.Gt()
                step_cond = ast.Compare(left=copy.deepcopy(cur_val_expr), ops=[cmp_op], comparators=[copy.deepcopy(stop_expr)])
                next_active: list[_BranchState] = []
                for ab in active:
                    exited.append(_BranchState(guard=_and_expr(ab.guard, _not_expr(step_cond)), env=dict(ab.env), status="normal"))
                    body_env = dict(ab.env)
                    body_env[target_id] = copy.deepcopy(cur_val_expr)
                    body_in = _BranchState(guard=_and_expr(ab.guard, step_cond), env=body_env)
                    res = self.lift_stmts(st.body, [body_in], in_loop=True, in_except=in_except, active_exc=active_exc)
                    for rb in res:
                        if rb.status in ("normal", "continue"):
                            next_active.append(_BranchState(guard=rb.guard, env=rb.env, status="normal"))
                        elif rb.status == "break":
                            exited.append(_BranchState(guard=rb.guard, env=rb.env, status="break_exit"))
                        else:
                            exited.append(rb)
                active = self._merge_normal_branches(next_active)
            return self._finalize_loop_branches(st, active, exited, in_except, active_exc)

        # Case 2: Static List / Tuple / str literal
        if isinstance(iter_sub, (ast.List, ast.Tuple)):
            elts = iter_sub.elts
            if len(elts) <= self.max_iters:
                self.loop_bound_proven = True
                return self._unroll_static_sequence(st, target_id, elts, branch, in_except, active_exc)
            self.bounded_by_loop_cap = True
            return self._unroll_static_sequence(st, target_id, elts[: self.max_iters], branch, in_except, active_exc)

        if isinstance(iter_sub, ast.Constant) and isinstance(iter_sub.value, str):
            chars = [ast.Constant(value=ch) for ch in iter_sub.value]
            if len(chars) <= self.max_iters:
                self.loop_bound_proven = True
                return self._unroll_static_sequence(st, target_id, chars, branch, in_except, active_exc)
            self.bounded_by_loop_cap = True
            return self._unroll_static_sequence(st, target_id, chars[: self.max_iters], branch, in_except, active_exc)

        # Case 3: Symbolic str / container iterable (requires str/container opt-in)
        if not self.uses_sc:
            raise UnsupportedConstructError("Symbolic sequence iteration requires allow_str_container opt-in.")
        self.bounded_by_loop_cap = True
        active = [branch]
        exited = []
        len_call = ast.Call(func=ast.Name(id="len", ctx=ast.Load()), args=[copy.deepcopy(iter_sub)], keywords=[])
        for k in range(self.max_iters):
            if not active:
                break
            step_cond = ast.Compare(left=ast.Constant(value=k), ops=[ast.Lt()], comparators=[copy.deepcopy(len_call)])
            next_active = []
            for ab in active:
                exited.append(_BranchState(guard=_and_expr(ab.guard, _not_expr(step_cond)), env=dict(ab.env), status="normal"))
                body_env = dict(ab.env)
                body_env[target_id] = ast.Subscript(
                    value=copy.deepcopy(iter_sub),
                    slice=ast.Constant(value=k),
                    ctx=ast.Load(),
                )
                body_in = _BranchState(guard=_and_expr(ab.guard, step_cond), env=body_env)
                res = self.lift_stmts(st.body, [body_in], in_loop=True, in_except=in_except, active_exc=active_exc)
                for rb in res:
                    if rb.status in ("normal", "continue"):
                        next_active.append(_BranchState(guard=rb.guard, env=rb.env, status="normal"))
                    elif rb.status == "break":
                        exited.append(_BranchState(guard=rb.guard, env=rb.env, status="break_exit"))
                    else:
                        exited.append(rb)
            active = self._merge_normal_branches(next_active)
        return self._finalize_loop_branches(st, active, exited, in_except, active_exc)

    def _unroll_static_sequence(
        self,
        st: ast.For,
        target_id: str,
        elts: list[ast.expr],
        branch: _BranchState,
        in_except: bool,
        active_exc: tuple[str, ast.expr] | None,
    ) -> list[_BranchState]:
        active: list[_BranchState] = [branch]
        exited: list[_BranchState] = []
        for elem in elts:
            if not active:
                break
            next_active: list[_BranchState] = []
            for ab in active:
                body_env = dict(ab.env)
                body_env[target_id] = copy.deepcopy(elem)
                res = self.lift_stmts(
                    st.body,
                    [_BranchState(guard=ab.guard, env=body_env)],
                    in_loop=True,
                    in_except=in_except,
                    active_exc=active_exc,
                )
                for rb in res:
                    if rb.status in ("normal", "continue"):
                        next_active.append(_BranchState(guard=rb.guard, env=rb.env, status="normal"))
                    elif rb.status == "break":
                        exited.append(_BranchState(guard=rb.guard, env=rb.env, status="break_exit"))
                    else:
                        exited.append(rb)
            active = self._merge_normal_branches(next_active)
        return self._finalize_loop_branches(st, active, exited, in_except, active_exc)

    def _is_while_cond_feasible(self, guard: ast.expr | None, cond: ast.expr) -> bool:
        """Return True unless Z3 proves (guard and cond) is UNSAT under self.dom."""
        try:
            import z3
        except ImportError:
            return True
        all_params = tuple(dict.fromkeys([*self.extracted.params, *self.extracted.self_attrs]))
        if not all_params:
            return True
        ctx = z3.Context()
        solver = z3.Solver(ctx=ctx)
        solver.set("timeout", 1000)
        z3_vars = build_z3_vars(all_params, self.dom, z3, solver, ctx=ctx)
        if z3_vars is None:
            return True
        try:
            if guard is not None:
                norm_g = normalize_expression(ast.Expression(body=copy.deepcopy(guard)))
                zg = ast_to_z3(norm_g, z3_vars, z3, ctx=ctx)
                solver.add(zg if z3.is_bool(zg) else (zg != z3.StringVal("", ctx=ctx) if z3.is_string(zg) else zg != 0))
            norm_c = normalize_expression(ast.Expression(body=copy.deepcopy(cond)))
            zc = ast_to_z3(norm_c, z3_vars, z3, ctx=ctx)
            solver.add(zc if z3.is_bool(zc) else (zc != z3.StringVal("", ctx=ctx) if z3.is_string(zc) else zc != 0))
            return solver.check() != z3.unsat
        except Exception:
            return True

    def _unroll_while(
        self,
        st: ast.While,
        branch: _BranchState,
        in_except: bool,
        active_exc: tuple[str, ast.expr] | None,
    ) -> list[_BranchState]:
        active: list[_BranchState] = [branch]
        exited: list[_BranchState] = []
        terminated_statically = False

        for _ in range(self.max_iters):
            if not active:
                terminated_statically = True
                break
            next_active: list[_BranchState] = []
            for ab in active:
                cond_sub = _subst_expr(st.test, ab.env)
                ok, val = _try_const_eval(cond_sub, {})
                if ok:
                    if not bool(val):
                        exited.append(_BranchState(guard=ab.guard, env=dict(ab.env), status="normal"))
                        continue
                    body_in = _BranchState(guard=ab.guard, env=dict(ab.env))
                else:
                    exited.append(_BranchState(guard=_and_expr(ab.guard, _not_expr(cond_sub)), env=dict(ab.env), status="normal"))
                    body_in = _BranchState(guard=_and_expr(ab.guard, cond_sub), env=dict(ab.env))
                res = self.lift_stmts(st.body, [body_in], in_loop=True, in_except=in_except, active_exc=active_exc)
                for rb in res:
                    if rb.status in ("normal", "continue"):
                        next_active.append(_BranchState(guard=rb.guard, env=rb.env, status="normal"))
                    elif rb.status == "break":
                        exited.append(_BranchState(guard=rb.guard, env=rb.env, status="break_exit"))
                    else:
                        exited.append(rb)
            active = self._merge_normal_branches(next_active)

        if active:
            # Check if remaining active branches actually satisfy False statically or via domain bounds
            still_alive: list[_BranchState] = []
            for ab in active:
                cond_sub = _subst_expr(st.test, ab.env)
                ok, val = _try_const_eval(cond_sub, {})
                if ok and not bool(val):
                    exited.append(_BranchState(guard=ab.guard, env=dict(ab.env), status="normal"))
                elif not self._is_while_cond_feasible(ab.guard, cond_sub):
                    exited.append(_BranchState(guard=ab.guard, env=dict(ab.env), status="normal"))
                else:
                    still_alive.append(ab)
            active = still_alive

        if active:
            self.bounded_by_loop_cap = True
        elif not terminated_statically:
            self.loop_bound_proven = True

        return self._finalize_loop_branches(st, active, exited, in_except, active_exc)

    def _finalize_loop_branches(
        self,
        st: ast.For | ast.While,
        active: list[_BranchState],
        exited: list[_BranchState],
        in_except: bool,
        active_exc: tuple[str, ast.expr] | None,
    ) -> list[_BranchState]:
        completed_normal = [b for b in exited if b.status == "normal"] + active
        break_exits = [
            _BranchState(guard=b.guard, env=b.env, status="normal")
            for b in exited
            if b.status == "break_exit"
        ]
        terminating = [b for b in exited if b.status in ("return", "raise")]
        if st.orelse and completed_normal:
            completed_normal = self.lift_stmts(
                st.orelse, completed_normal, in_loop=False, in_except=in_except, active_exc=active_exc
            )
        return [*terminating, *completed_normal, *break_exits]


@dataclass
class _LiftedCfgDetails:
    plan: CfgComparisonPlan
    extracted: _ExtractedFunc
    terminal_branches: tuple[_BranchState, ...]
    int_constants: tuple[int, ...]
    str_constants: tuple[str, ...]
    has_implicit_try_catch: bool


def _lift_function_cfg_detailed(
    func_src: str,
    assumptions: DomainAssumption | None = None,
) -> _LiftedCfgDetails:
    dom = assumptions or DomainAssumption()
    extracted = _extract_function_node(func_src)
    lifter = _CfgLifter(extracted, dom)
    all_params = extracted.params + extracted.self_attrs
    init_env = {p: ast.Name(id=p, ctx=ast.Load()) for p in all_params}
    raw_branches = lifter.lift_stmts(extracted.fn_node.body, [_BranchState(guard=None, env=init_env)])

    paths: list[CfgPathOutcome] = []
    terminal_branches: list[_BranchState] = []
    for b in raw_branches:
        if b.status == "normal":
            # Implicit fallthrough returns None
            tb = _BranchState(
                guard=b.guard,
                env=b.env,
                status="return",
                outcome_expr=ast.Constant(value=None),
            )
        else:
            tb = b
        terminal_branches.append(tb)
        guard_ast = tb.guard if tb.guard is not None else ast.Constant(value=True)
        ast.fix_missing_locations(guard_ast)
        guard_src = ast.unparse(guard_ast)
        out_ast = tb.outcome_expr if tb.outcome_expr is not None else ast.Constant(value=None)
        ast.fix_missing_locations(out_ast)
        out_src = ast.unparse(out_ast)
        paths.append(
            CfgPathOutcome(
                guard_src=guard_src,
                outcome_kind="raise" if tb.status == "raise" else "return",
                value_or_exc_src=out_src,
                exc_type=tb.exc_type,
            )
        )

    for ep in lifter.extra_try_paths:
        if ep not in paths:
            paths.append(ep)

    bounded_cap = lifter.bounded_by_loop_cap
    loop_proven = lifter.saw_loop and lifter.loop_bound_proven and not bounded_cap

    plan = CfgComparisonPlan(
        name=extracted.name,
        params=extracted.params,
        paths=tuple(paths),
        bounded_by_loop_cap=bounded_cap,
        loop_bound_proven=loop_proven,
        uses_str_or_container=lifter.uses_sc,
        is_method=extracted.is_method,
        exceptions_modelled=lifter.exceptions_modelled,
        self_attrs=extracted.self_attrs,
    )
    return _LiftedCfgDetails(
        plan=plan,
        extracted=extracted,
        terminal_branches=tuple(terminal_branches),
        int_constants=tuple(sorted(lifter.int_constants)),
        str_constants=tuple(sorted(lifter.str_constants)),
        has_implicit_try_catch=lifter.has_implicit_try_catch,
    )


def lift_function_cfg(
    func_src: str,
    assumptions: DomainAssumption | None = None,
) -> CfgComparisonPlan:
    """Lift a Python function or method to a CFG comparison plan."""
    return _lift_function_cfg_detailed(func_src, assumptions=assumptions).plan


def _eval_func_ast(
    fn_node: ast.FunctionDef,
    env: dict[str, Any],
    max_loop_iters: int,
) -> tuple[bool, Any, bool]:
    """Execute a validated FunctionDef with exact Python semantics.

    Returns (ok, value_or_exc_str, hit_loop_cap).
    """
    local_env = {k: copy.deepcopy(v) for k, v in env.items()}
    iter_budget = max(max_loop_iters, 64)
    hit_cap = False

    def _eval_expr(e: ast.expr) -> Any:
        ok, val = eval_python_ast(ast.Expression(body=e), local_env)
        if not ok:
            # Reconstruct real exception type if possible via eval_python_ast message
            exc_type_name, _, msg = str(val).partition(": ")
            exc_map: dict[str, type[BaseException]] = {
                "ZeroDivisionError": ZeroDivisionError,
                "TypeError": TypeError,
                "ValueError": ValueError,
                "KeyError": KeyError,
                "IndexError": IndexError,
                "AttributeError": AttributeError,
                "MemoryError": MemoryError,
                "RuntimeError": RuntimeError,
            }
            cls = exc_map.get(exc_type_name, RuntimeError)
            raise cls(msg)
        return val

    def _make_exc(stmt: ast.Raise, active_exc_obj: BaseException | None) -> BaseException:
        if stmt.exc is None:
            if active_exc_obj is None:
                raise RuntimeError("No active exception to re-raise")
            return active_exc_obj
        exc_map: dict[str, type[BaseException]] = {
            "Exception": Exception,
            "ValueError": ValueError,
            "TypeError": TypeError,
            "ZeroDivisionError": ZeroDivisionError,
            "KeyError": KeyError,
            "IndexError": IndexError,
            "RuntimeError": RuntimeError,
            "AssertionError": AssertionError,
            "LookupError": LookupError,
            "ArithmeticError": ArithmeticError,
        }
        if isinstance(stmt.exc, ast.Name):
            return exc_map[stmt.exc.id]()
        if isinstance(stmt.exc, ast.Call) and isinstance(stmt.exc.func, ast.Name):
            args = [_eval_expr(a) for a in stmt.exc.args]
            return exc_map[stmt.exc.func.id](*args)
        raise RuntimeError("Unsupported raise")

    def _exec_stmts(stmts: list[ast.stmt], active_exc_obj: BaseException | None = None) -> None:
        nonlocal hit_cap
        for st in stmts:
            if isinstance(st, ast.Pass):
                continue
            if isinstance(st, ast.Expr):
                continue
            if isinstance(st, ast.Return):
                val = _eval_expr(st.value) if st.value is not None else None
                raise _ReturnSignal(val)
            if isinstance(st, ast.Raise):
                raise _make_exc(st, active_exc_obj)
            if isinstance(st, ast.Break):
                raise _BreakSignal()
            if isinstance(st, ast.Continue):
                raise _ContinueSignal()
            if isinstance(st, ast.Assign):
                val = _eval_expr(st.value)
                tgt = st.targets[0]
                if isinstance(tgt, ast.Name):
                    local_env[tgt.id] = val
                elif isinstance(tgt, (ast.Tuple, ast.List)):
                    seq = list(val)
                    if len(seq) != len(tgt.elts):
                        raise ValueError("not enough/too many values to unpack")
                    for el, v_item in zip(tgt.elts, seq):
                        assert isinstance(el, ast.Name)
                        local_env[el.id] = v_item
                continue
            if isinstance(st, ast.AnnAssign):
                assert isinstance(st.target, ast.Name) and st.value is not None
                local_env[st.target.id] = _eval_expr(st.value)
                continue
            if isinstance(st, ast.AugAssign):
                assert isinstance(st.target, ast.Name)
                lhs = local_env[st.target.id]
                rhs = _eval_expr(st.value)
                if isinstance(st.op, ast.Add):
                    local_env[st.target.id] = lhs + rhs
                elif isinstance(st.op, ast.Sub):
                    local_env[st.target.id] = lhs - rhs
                elif isinstance(st.op, ast.Mult):
                    local_env[st.target.id] = lhs * rhs
                elif isinstance(st.op, ast.FloorDiv):
                    local_env[st.target.id] = lhs // rhs
                elif isinstance(st.op, ast.Mod):
                    local_env[st.target.id] = lhs % rhs
                continue
            if isinstance(st, ast.If):
                if _eval_expr(st.test):
                    _exec_stmts(st.body, active_exc_obj)
                else:
                    _exec_stmts(st.orelse, active_exc_obj)
                continue
            if isinstance(st, ast.Try):
                try:
                    _exec_stmts(st.body, active_exc_obj)
                except (_ReturnSignal, _BreakSignal, _ContinueSignal, _LoopCapSignal):
                    raise
                except BaseException as exc_obj:
                    handled = False
                    exc_tname = type(exc_obj).__name__
                    for h in st.handlers:
                        h_names = _handler_exc_names(h)
                        if _exc_matches_handler(exc_tname, h_names):
                            handled = True
                            if h.name:
                                local_env[h.name] = exc_obj
                            try:
                                _exec_stmts(h.body, active_exc_obj=exc_obj)
                            finally:
                                if h.name and h.name in local_env:
                                    del local_env[h.name]
                            break
                    if not handled:
                        raise
                else:
                    _exec_stmts(st.orelse, active_exc_obj)
                finally:
                    if st.finalbody:
                        _exec_stmts(st.finalbody, active_exc_obj)
                continue
            if isinstance(st, ast.For):
                assert isinstance(st.target, ast.Name)
                if (
                    isinstance(st.iter, ast.Call)
                    and isinstance(st.iter.func, ast.Name)
                    and st.iter.func.id == "range"
                ):
                    r_args = [_eval_expr(a) for a in st.iter.args]
                    it = range(*r_args)
                else:
                    it = _eval_expr(st.iter)
                broke = False
                steps = 0
                for item in it:
                    steps += 1
                    if steps > iter_budget:
                        hit_cap = True
                        raise _LoopCapSignal()
                    local_env[st.target.id] = item
                    try:
                        _exec_stmts(st.body, active_exc_obj)
                    except _ContinueSignal:
                        continue
                    except _BreakSignal:
                        broke = True
                        break
                if not broke:
                    _exec_stmts(st.orelse, active_exc_obj)
                continue
            if isinstance(st, ast.While):
                broke = False
                steps = 0
                while _eval_expr(st.test):
                    steps += 1
                    if steps > iter_budget:
                        hit_cap = True
                        raise _LoopCapSignal()
                    try:
                        _exec_stmts(st.body, active_exc_obj)
                    except _ContinueSignal:
                        continue
                    except _BreakSignal:
                        broke = True
                        break
                if not broke:
                    _exec_stmts(st.orelse, active_exc_obj)
                continue

    try:
        _exec_stmts(fn_node.body)
        return True, None, hit_cap
    except _ReturnSignal as ret:
        return True, ret.value, hit_cap
    except _LoopCapSignal:
        return False, "LoopCapExceeded", True
    except BaseException as exc:
        return False, f"{type(exc).__name__}: {exc}", hit_cap


def _try_z3_cfg_solve(
    d_old: _LiftedCfgDetails,
    d_new: _LiftedCfgDetails,
    all_vars: tuple[str, ...],
    dom: DomainAssumption,
) -> tuple[str, str, dict[str, Any] | None, bool]:
    """Attempt Z3 equivalence/counterexample check on CFG paths.

    Returns (kind, reason, candidate, z3_unbounded_proof).
    kind in {"EQUIVALENT", "CANDIDATE", "NONE"}.
    """
    if (
        d_old.plan.bounded_by_loop_cap
        or d_new.plan.bounded_by_loop_cap
        or d_old.has_implicit_try_catch
        or d_new.has_implicit_try_catch
    ):
        return "NONE", "", None, False

    try:
        import z3
    except ImportError:
        return "NONE", "", None, False

    # Ensure no FloorDiv/Mod/None/single-index Subscript anywhere in guards/outcomes
    for b in (*d_old.terminal_branches, *d_new.terminal_branches):
        for expr in (b.guard, b.outcome_expr):
            if expr is None:
                continue
            for node in ast.walk(expr):
                if isinstance(node, (ast.FloorDiv, ast.Mod)):
                    return "NONE", "", None, False
                if isinstance(node, ast.Constant) and node.value is None:
                    return "NONE", "", None, False
                if isinstance(node, ast.Subscript) and not isinstance(node.slice, ast.Slice):
                    return "NONE", "", None, False

    ctx = z3.Context()
    solver = z3.Solver(ctx=ctx)
    solver.set("timeout", 3000)
    z3_vars = build_z3_vars(all_vars, dom, z3, solver, ctx=ctx)
    if z3_vars is None:
        return "NONE", "", None, False

    # Map each distinct raise (exc_type, exc_msg) to a unique non-zero integer tag.
    exc_tags: dict[tuple[str, str], int] = {}

    def _exc_key(b: _BranchState) -> tuple[str, str]:
        et = b.exc_type or "Exception"
        msg = ast.unparse(b.outcome_expr) if b.outcome_expr is not None else et
        return (et, msg)

    def _tag_for(b: _BranchState) -> int:
        if b.status != "raise":
            return 0
        key = _exc_key(b)
        if key not in exc_tags:
            exc_tags[key] = len(exc_tags) + 1
        return exc_tags[key]

    def _guard_to_z3(g: ast.expr | None) -> Any:
        if g is None:
            return z3.BoolVal(True, ctx=ctx)
        norm = normalize_expression(ast.Expression(body=copy.deepcopy(g)))
        zg = ast_to_z3(norm, z3_vars, z3, ctx=ctx)
        if z3.is_bool(zg):
            return zg
        if z3.is_string(zg):
            return zg != z3.StringVal("", ctx=ctx)
        return zg != 0

    def _val_to_z3(e: ast.expr | None) -> tuple[Any, str]:
        if e is None:
            return z3.IntVal(0, ctx=ctx), "none"
        norm = normalize_expression(ast.Expression(body=copy.deepcopy(e)))
        zv = ast_to_z3(norm, z3_vars, z3, ctx=ctx)
        if z3.is_bool(zv):
            return zv, "bool"
        if z3.is_string(zv):
            return zv, "str"
        return zv, "int"

    try:
        def _fold_plan(branches: tuple[_BranchState, ...]) -> tuple[Any, Any, str | None]:
            # Check all return value sorts are consistent
            ret_kinds: set[str] = set()
            encoded: list[tuple[Any, int, Any]] = []
            for b in branches:
                zg = _guard_to_z3(b.guard)
                tag = _tag_for(b)
                if tag == 0:
                    zv, rk = _val_to_z3(b.outcome_expr)
                    ret_kinds.add(rk)
                else:
                    zv = z3.IntVal(0, ctx=ctx)
                encoded.append((zg, tag, zv))
            if len(ret_kinds) > 1:
                raise ValueError("Mixed return value types across CFG paths")
            rk_final = next(iter(ret_kinds), "int")
            default_val: Any = (
                z3.BoolVal(False, ctx=ctx)
                if rk_final == "bool"
                else (z3.StringVal("", ctx=ctx) if rk_final == "str" else z3.IntVal(0, ctx=ctx))
            )
            tag_acc: Any = z3.IntVal(0, ctx=ctx)
            val_acc: Any = default_val
            for zg, tag, zv in reversed(encoded):
                tag_acc = z3.If(zg, z3.IntVal(tag, ctx=ctx), tag_acc)
                if tag == 0:
                    val_acc = z3.If(zg, zv, val_acc)
            return tag_acc, val_acc, rk_final

        tag_o, val_o, rk_o = _fold_plan(d_old.terminal_branches)
        tag_n, val_n, rk_n = _fold_plan(d_new.terminal_branches)
        if rk_o != rk_n:
            return "NONE", "", None, False

        diff_cond = z3.Or(tag_o != tag_n, z3.And(tag_o == 0, val_o != val_n))
        solver.add(diff_cond)
        res = solver.check()
        if res == z3.unsat:
            return (
                "EQUIVALENT",
                "Z3 proved CFG path outcomes identical across modelled domain.",
                None,
                True,
            )
        if res == z3.sat:
            model = solver.model()
            cand: dict[str, Any] = {}
            for v, zv in z3_vars.items():
                val = model.eval(zv, model_completion=True)
                if z3.is_bool(zv):
                    cand[v] = z3.is_true(val)
                elif z3.is_string(zv):
                    cand[v] = val.as_string()
                else:
                    cand[v] = val.as_long()
            return "CANDIDATE", "Z3 CFG solver found candidate distinguishing input.", cand, False
    except Exception:
        return "NONE", "", None, False

    return "NONE", "", None, False


def _deterministic_random_probes(
    per_var: list[list[Any]],
    all_vars: tuple[str, ...],
    max_samples: int = 128,
) -> list[dict[str, Any]]:
    """Generate deterministic Hypothesis-style pseudo-random probes beyond Cartesian head."""
    if not per_var or any(not vals for vals in per_var):
        return []
    rng = random.Random(20261225)
    probes: list[dict[str, Any]] = []
    for _ in range(max_samples):
        probes.append({v: rng.choice(vals) for v, vals in zip(all_vars, per_var)})
    return probes


def compare_functions_cfg(
    func_old_src: str,
    func_new_src: str,
    assumptions: DomainAssumption | None = None,
) -> SemanticVerdict:
    """Compare two Python functions/methods via exception-aware CFG lifting, Z3, and replay."""
    dom = assumptions or DomainAssumption()
    dom_summary_base = format_domain_summary(dom)

    try:
        d_old = _lift_function_cfg_detailed(func_old_src, assumptions=dom)
        d_new = _lift_function_cfg_detailed(func_new_src, assumptions=dom)
    except ExpressionSyntaxError as exc:
        st = VerdictStatus.ERROR
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=str(exc),
            assumptions=dom,
            domain_summary=dom_summary_base,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )
    except UnsupportedConstructError as exc:
        st = VerdictStatus.UNSUPPORTED
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=str(exc),
            assumptions=dom,
            domain_summary=dom_summary_base,
            exceptions_modelled=dom.allow_exceptions,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )

    p_old, p_new = d_old.plan, d_new.plan
    if p_old.params != p_new.params:
        st = VerdictStatus.UNSUPPORTED
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=f"Parameter signatures differ: {p_old.params} vs {p_new.params}",
            assumptions=dom,
            domain_summary=dom_summary_base,
            path_count=max(len(p_old.paths), len(p_new.paths)),
            exceptions_modelled=p_old.exceptions_modelled or p_new.exceptions_modelled,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )

    bounded_cap = p_old.bounded_by_loop_cap or p_new.bounded_by_loop_cap
    loop_proven = (p_old.loop_bound_proven or p_new.loop_bound_proven) and not bounded_cap
    exc_modelled = p_old.exceptions_modelled or p_new.exceptions_modelled or dom.allow_exceptions
    path_count = max(len(p_old.paths), len(p_new.paths))
    dom_summary = format_domain_summary(
        dom,
        extra=f"bounded_by_loop_cap={bounded_cap}; loop_bound_proven={loop_proven}",
    )

    all_vars = tuple(dict.fromkeys([*p_old.params, *p_old.self_attrs, *p_new.self_attrs]))
    is_method = p_old.is_method or p_new.is_method
    allow_safe_builtins = (
        p_old.uses_str_or_container
        or p_new.uses_str_or_container
        or is_str_container_enabled(dom)
        or exc_modelled
    )

    def _verify_candidate(cand: dict[str, Any], backend: str) -> SemanticVerdict:
        replay = replay_function_in_subprocess(
            func_old_src,
            func_new_src,
            p_old.name,
            cand,
            allow_safe_builtins=allow_safe_builtins,
            func_name_new=p_new.name,
            is_method=is_method,
        )
        if replay.error is not None:
            st = VerdictStatus.UNKNOWN
            return SemanticVerdict(
                expr_old=func_old_src.strip(),
                expr_new=func_new_src.strip(),
                status=st,
                reason=f"Candidate input failed subprocess replay: {replay.error}",
                assumptions=dom,
                solver_backend=backend,
                solver_candidate=cand,
                replay_outcome=replay,
                domain_summary=dom_summary,
                path_count=path_count,
                exceptions_modelled=exc_modelled,
                evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
            )
        if replay.diverged:
            st = VerdictStatus.DIFFERENT
            return SemanticVerdict(
                expr_old=func_old_src.strip(),
                expr_new=func_new_src.strip(),
                status=st,
                reason="CFG distinguishing input verified by isolated Python function replay.",
                assumptions=dom,
                solver_backend=backend,
                solver_candidate=cand,
                verified_witness=cand,
                replay_outcome=replay,
                domain_summary=dom_summary,
                path_count=path_count,
                exceptions_modelled=exc_modelled,
                evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
            )
        st = VerdictStatus.UNKNOWN
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason="Candidate input did not diverge under isolated Python function replay.",
            assumptions=dom,
            solver_backend=backend,
            solver_candidate=cand,
            replay_outcome=replay,
            domain_summary=dom_summary,
            path_count=path_count,
            exceptions_modelled=exc_modelled,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )

    # 0. Guard decorators and default parameter values before structural path comparison.
    if d_old.extracted.dec_names != d_new.extracted.dec_names:
        st = VerdictStatus.UNSUPPORTED
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=f"Function decorators differ: {d_old.extracted.dec_names} vs {d_new.extracted.dec_names}",
            assumptions=dom,
            domain_summary=dom_summary,
            path_count=path_count,
            exceptions_modelled=exc_modelled,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )

    if d_old.extracted.defaults != d_new.extracted.defaults:
        # Probe calling with required (non-defaulted) parameters so Python uses each function's defaults.
        req_params = [
            p for p, d1, d2 in zip(d_old.extracted.params, d_old.extracted.defaults, d_new.extracted.defaults)
            if d1 is None or d2 is None
        ]
        probe_env = {p: 0 for p in req_params}
        verdict = _verify_candidate(probe_env, "cfg-default-replay")
        if verdict.status == VerdictStatus.DIFFERENT:
            return verdict
        st = VerdictStatus.UNSUPPORTED
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=f"Default parameter values differ: {d_old.extracted.defaults} vs {d_new.extracted.defaults}",
            assumptions=dom,
            domain_summary=dom_summary,
            path_count=path_count,
            exceptions_modelled=exc_modelled,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )

    # 1. Exact CFG path AST equality when loop bounds are proven (never when capped without proof!)
    if not bounded_cap and not d_old.has_implicit_try_catch and not d_new.has_implicit_try_catch:
        if p_old.paths == p_new.paths and len(p_old.paths) > 0:
            st = VerdictStatus.EQUIVALENT
            return SemanticVerdict(
                expr_old=func_old_src.strip(),
                expr_new=func_new_src.strip(),
                status=st,
                reason="Lifted CFG path guards and outcomes are structurally identical.",
                assumptions=dom,
                solver_backend="cfg-normalized",
                domain_summary=dom_summary,
                path_count=path_count,
                exceptions_modelled=exc_modelled,
                evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
            )

    # 2. Zero-parameter functions
    if not all_vars:
        o1_ok, o1_val, cap1 = _eval_func_ast(d_old.extracted.fn_node, {}, dom.max_loop_iterations)
        o2_ok, o2_val, cap2 = _eval_func_ast(d_new.extracted.fn_node, {}, dom.max_loop_iterations)
        if not (cap1 or cap2) and outcomes_diverge((o1_ok, o1_val), (o2_ok, o2_val)):
            return _verify_candidate({}, "cfg-const")
        if not bounded_cap and not (cap1 or cap2):
            st = VerdictStatus.EQUIVALENT
            return SemanticVerdict(
                expr_old=func_old_src.strip(),
                expr_new=func_new_src.strip(),
                status=st,
                reason="Zero-parameter functions evaluate identically across proven CFG.",
                assumptions=dom,
                solver_backend="cfg-const",
                domain_summary=dom_summary,
                path_count=path_count,
                exceptions_modelled=exc_modelled,
                evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
            )
        # If loop cap was hit without proof and no divergence seen, fall through to honest UNKNOWN check

    # 3. Try Z3 CFG solver when sound (proven bounds, no implicit try/except, Z3-compatible types)
    z3_kind, z3_reason, z3_cand, z3_unbounded = _try_z3_cfg_solve(d_old, d_new, all_vars, dom)
    if z3_kind == "EQUIVALENT" and z3_unbounded and not bounded_cap:
        st = VerdictStatus.EQUIVALENT
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=z3_reason,
            assumptions=dom,
            solver_backend="z3-cfg",
            domain_summary=dom_summary,
            path_count=path_count,
            exceptions_modelled=exc_modelled,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )
    if z3_kind == "CANDIDATE" and z3_cand is not None:
        v = _verify_candidate(z3_cand, "z3-cfg")
        if v.status == VerdictStatus.DIFFERENT:
            return v

    # 4. Bounded Python-semantics CFG execution + boundary + Hypothesis-style random probes
    constants = tuple(sorted(set(d_old.int_constants) | set(d_new.int_constants)))
    str_constants = tuple(sorted(set(d_old.str_constants) | set(d_new.str_constants)))
    has_none = any(
        isinstance(n, ast.Constant) and n.value is None
        for n in itertools.chain(ast.walk(d_old.extracted.fn_node), ast.walk(d_new.extracted.fn_node))
    )

    per_var: list[list[Any]] = []
    all_exhaustive = True
    any_truncated = False
    for v in all_vars:
        vals, ex, trunc = candidate_values_for_var(
            v, dom, constants, has_none=has_none, str_constants=str_constants
        )
        per_var.append(vals)
        all_exhaustive = all_exhaustive and ex
        any_truncated = any_truncated or trunc

    max_checks = 4096
    checked = 0
    total_space = 1
    for vals in per_var:
        total_space *= len(vals)

    any_runtime_cap = False
    if all_vars:
        for combo in itertools.product(*per_var):
            if checked >= max_checks:
                all_exhaustive = False
                any_truncated = True
                break
            env = dict(zip(all_vars, combo))
            o1_ok, o1_val, cap1 = _eval_func_ast(d_old.extracted.fn_node, env, dom.max_loop_iterations)
            o2_ok, o2_val, cap2 = _eval_func_ast(d_new.extracted.fn_node, env, dom.max_loop_iterations)
            checked += 1
            if cap1 or cap2:
                any_runtime_cap = True
                continue
            if outcomes_diverge((o1_ok, o1_val), (o2_ok, o2_val)):
                v = _verify_candidate(env, "cfg-boundary")
                if v.status == VerdictStatus.DIFFERENT:
                    return v

        if not all_exhaustive:
            for env in _deterministic_random_probes(per_var, all_vars):
                o1_ok, o1_val, cap1 = _eval_func_ast(d_old.extracted.fn_node, env, dom.max_loop_iterations)
                o2_ok, o2_val, cap2 = _eval_func_ast(d_new.extracted.fn_node, env, dom.max_loop_iterations)
                checked += 1
                if cap1 or cap2:
                    any_runtime_cap = True
                    continue
                if outcomes_diverge((o1_ok, o1_val), (o2_ok, o2_val)):
                    v = _verify_candidate(env, "cfg-probe")
                    if v.status == VerdictStatus.DIFFERENT:
                        return v

    # Soundness gate: NEVER claim EQUIVALENT if bounded_by_loop_cap without proof or domain truncated without bounded_exhaustive=True!
    can_claim_finite_equiv = (
        all_exhaustive
        and checked == total_space
        and not any_runtime_cap
        and not bounded_cap
        and not any_truncated
    )
    if can_claim_finite_equiv:
        st = VerdictStatus.EQUIVALENT
        return SemanticVerdict(
            expr_old=func_old_src.strip(),
            expr_new=func_new_src.strip(),
            status=st,
            reason=(
                f"Exhaustively verified across all {checked} combinations in declared finite domain"
                + (" (bounded_exhaustive=True)." if dom.bounded_exhaustive else ".")
            ),
            assumptions=dom,
            solver_backend="cfg-exhaustive",
            domain_summary=dom_summary,
            path_count=path_count,
            exceptions_modelled=exc_modelled,
            evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
        )

    reasons: list[str] = [f"Checked {checked} CFG probes without confirmed divergence"]
    if bounded_cap and not loop_proven:
        reasons.append(f"loop bound unproven (capped at max_loop_iterations={dom.max_loop_iterations})")
    if any_truncated and not dom.bounded_exhaustive:
        reasons.append("input domain truncated without unbounded Z3 proof or bounded_exhaustive=True")
    if any_runtime_cap:
        reasons.append("runtime loop cap hit on probe inputs")
    st = VerdictStatus.UNKNOWN
    return SemanticVerdict(
        expr_old=func_old_src.strip(),
        expr_new=func_new_src.strip(),
        status=st,
        reason="; ".join(reasons) + ".",
        assumptions=dom,
        solver_backend="cfg-boundary",
        domain_summary=dom_summary,
        path_count=path_count,
        exceptions_modelled=exc_modelled,
        evidence_id=make_semantic_evidence_id(func_old_src, func_new_src, st),
    )
