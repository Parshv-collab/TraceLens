"""Strict Python callee signature extraction and call-site argument binding (Stage 3.1 P3)."""

from __future__ import annotations

import ast
import copy
from dataclasses import dataclass, field
from typing import Any

from tracelens.semantic.solver import eval_python_ast


@dataclass(frozen=True)
class CalleeSignature:
    """Normalized callable signature including parameter kinds, defaults, and enclosing class metadata."""

    name: str
    posonly_params: tuple[str, ...] = ()
    pos_or_kw_params: tuple[str, ...] = ()
    kwonly_params: tuple[str, ...] = ()
    has_vararg: bool = False
    has_kwarg: bool = False
    pure_defaults: dict[str, ast.expr] = field(default_factory=dict)
    opaque_default_params: frozenset[str] = frozenset()
    is_method: bool = False
    owner_class: str = ""
    method_kind: str = ""  # "" | "instance" | "classmethod" | "staticmethod"

    @property
    def all_positional_slots(self) -> tuple[str, ...]:
        return (*self.posonly_params, *self.pos_or_kw_params)

    @property
    def all_named_params(self) -> tuple[str, ...]:
        return (*self.posonly_params, *self.pos_or_kw_params, *self.kwonly_params)

    def digest(self) -> tuple[Any, ...]:
        defs = tuple((k, ast.dump(v)) for k, v in sorted(self.pure_defaults.items()))
        return (
            self.name, self.posonly_params, self.pos_or_kw_params, self.kwonly_params,
            self.has_vararg, self.has_kwarg, defs, tuple(sorted(self.opaque_default_params)),
            self.is_method, self.owner_class, self.method_kind,
        )


@dataclass(frozen=True)
class BoundCallResult:
    """Exact Python-semantics binding outcome for a single call site."""

    status: str  # ok | unresolved_variadic | invalid_arity | invalid_kw_for_posonly | duplicate_arg | unknown_kw | opaque_default | missing_required | unknown_witness_param
    bound_args: dict[str, ast.expr] = field(default_factory=dict)
    default_bound_params: frozenset[str] = frozenset()
    reason: str = ""


def signature_from_param_tuple(name: str, params: tuple[str, ...]) -> CalleeSignature:
    """Build a simple CalleeSignature from legacy parameter name tuples."""
    return CalleeSignature(name=name, pos_or_kw_params=tuple(params))


def callee_param_tuple(src: str, callee_short: str) -> tuple[str, ...]:
    """Return non-receiver positional parameter names for `callee_short`."""
    sig = extract_callee_signature(src, callee_short)
    return sig.all_positional_slots if sig is not None else ()


def _literal_ast_from_value(val: Any) -> ast.expr | None:
    if val is None or type(val) in (bool, int, str, float):
        return ast.Constant(value=val)
    if isinstance(val, tuple):
        elts = [_literal_ast_from_value(x) for x in val]
        if all(e is not None for e in elts):
            return ast.Tuple(elts=[e for e in elts if e is not None], ctx=ast.Load())
    return None


def _extract_defaults(fn: ast.FunctionDef | ast.AsyncFunctionDef, skip_first: bool) -> tuple[dict[str, ast.expr], frozenset[str]]:
    pos_all = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args)]
    pos_defs = [None] * (len(pos_all) - len(fn.args.defaults)) + list(fn.args.defaults)
    pairs = list(zip(pos_all, pos_defs))
    if skip_first and pairs:
        pairs = pairs[1:]
    pairs.extend(zip([a.arg for a in fn.args.kwonlyargs], fn.args.kw_defaults))
    pure, opaque = {}, set()
    for pname, dnode in pairs:
        if dnode is None:
            continue
        ok, val = eval_python_ast(ast.Expression(body=copy.deepcopy(dnode)), {})
        lit = _literal_ast_from_value(val) if ok else None
        if lit is not None:
            pure[pname] = lit
        else:
            opaque.add(pname)
    return pure, frozenset(opaque)


def _method_decorator_kind(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    for dec in fn.decorator_list:
        dname = dec.id if isinstance(dec, ast.Name) else (dec.attr if isinstance(dec, ast.Attribute) else "")
        if dname in ("staticmethod", "classmethod"):
            return dname
    return "instance"


def _find_in_stmts(
    stmts: list[ast.stmt], target_parts: tuple[str, ...], class_stack: tuple[str, ...],
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef | None, str, str]:
    mem_n = target_parts[-1]
    want_cls = target_parts[:-1]
    for node in stmts:
        if isinstance(node, ast.ClassDef):
            nxt_stack = (*class_stack, node.name)
            if want_cls and nxt_stack == want_cls:
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == mem_n:
                        return item, ".".join(nxt_stack), _method_decorator_kind(item)
            sub = _find_in_stmts(node.body, target_parts, nxt_stack)
            if sub[0] is not None:
                return sub
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not want_cls and not class_stack and node.name == mem_n:
                return node, "", ""
            if not want_cls and node.body:
                sub = _find_in_stmts(node.body, target_parts, class_stack)
                if sub[0] is not None:
                    return sub
    return None, "", ""


def find_fn_node_with_context(
    src: str, func_name: str,
) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef | None, str, str]:
    """Locate function AST node along with enclosing class name and method kind."""
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return None, "", ""
    parts = tuple(func_name.split(".")) if "." in func_name else (func_name,)
    return _find_in_stmts(tree.body, parts, ())


def find_fn_node(src: str, func_name: str) -> tuple[ast.FunctionDef | ast.AsyncFunctionDef | None, bool]:
    """Locate function AST node matching top-level or `Class.method` name."""
    fn, owner_cls, _ = find_fn_node_with_context(src, func_name)
    return fn, bool(owner_cls)


def extract_callee_signature(src: str, func_name: str) -> CalleeSignature | None:
    """Extract normalized CalleeSignature with enclosing-class method detection and pure defaults."""
    fn, owner_cls, method_kind = find_fn_node_with_context(src, func_name)
    if fn is None:
        return None
    is_method = bool(owner_cls)
    posonly = [a.arg for a in fn.args.posonlyargs]
    pos_kw = [a.arg for a in fn.args.args]
    skip = is_method and method_kind in ("instance", "classmethod") and bool(posonly or pos_kw)
    if skip:
        if posonly:
            posonly = posonly[1:]
        elif pos_kw:
            pos_kw = pos_kw[1:]
    kwonly = tuple(a.arg for a in fn.args.kwonlyargs)
    pure_defs, opaque_defs = _extract_defaults(fn, skip)
    return CalleeSignature(
        name=fn.name, posonly_params=tuple(posonly), pos_or_kw_params=tuple(pos_kw),
        kwonly_params=kwonly, has_vararg=fn.args.vararg is not None, has_kwarg=fn.args.kwarg is not None,
        pure_defaults=pure_defs, opaque_default_params=opaque_defs,
        is_method=is_method, owner_class=owner_cls, method_kind=method_kind,
    )


def _bind_keywords(
    call: ast.Call, sig: CalleeSignature, bound: dict[str, ast.expr],
) -> BoundCallResult | None:
    posonly_set = set(sig.posonly_params)
    kw_allowed = set(sig.pos_or_kw_params) | set(sig.kwonly_params)
    for kw in call.keywords:
        if kw.arg is None:
            return BoundCallResult("unresolved_variadic", reason="**kwargs call unpacking is unsupported")
        if kw.arg in posonly_set:
            if sig.has_kwarg:
                return BoundCallResult("unresolved_variadic", reason=f"Keyword '{kw.arg}' captured by **kwargs vs posonly")
            return BoundCallResult("invalid_kw_for_posonly", reason=f"Positional-only parameter '{kw.arg}' passed by keyword")
        if kw.arg in bound:
            return BoundCallResult("duplicate_arg", reason=f"Multiple values bound for argument '{kw.arg}'")
        if kw.arg not in kw_allowed:
            if sig.has_kwarg:
                return BoundCallResult("unresolved_variadic", reason=f"Keyword '{kw.arg}' enters **kwargs")
            return BoundCallResult("unknown_kw", reason=f"Unexpected keyword argument '{kw.arg}'")
        bound[kw.arg] = kw.value
    return None


def bind_call_arguments(
    call: ast.Call, callee_sig: CalleeSignature, witness_keys: set[str] | tuple[str, ...] | dict[str, Any],
) -> BoundCallResult:
    """Bind call-site AST expressions to callee parameters following Python's bind rules."""
    if any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
        return BoundCallResult("unresolved_variadic", reason="Starred *args/**kwargs call cannot be bound statically")
    pos_slots = callee_sig.all_positional_slots
    if len(call.args) > len(pos_slots):
        if callee_sig.has_vararg:
            return BoundCallResult("unresolved_variadic", reason="Excess positional args routed into *args")
        return BoundCallResult("invalid_arity", reason=f"Too many positional arguments ({len(call.args)} > {len(pos_slots)})")
    bound: dict[str, ast.expr] = {pos_slots[i]: arg for i, arg in enumerate(call.args)}
    if err := _bind_keywords(call, callee_sig, bound):
        return err
    def_bound: set[str] = set()
    for p in callee_sig.all_named_params:
        if p in bound:
            continue
        if p in callee_sig.pure_defaults:
            bound[p] = copy.deepcopy(callee_sig.pure_defaults[p])
            def_bound.add(p)
        elif p in callee_sig.opaque_default_params:
            return BoundCallResult("opaque_default", reason=f"Callee parameter '{p}' has non-literal default")
        else:
            return BoundCallResult("missing_required", reason=f"Missing required callee argument '{p}'")
    wkeys = set(witness_keys)
    missing_w = sorted(wkeys - set(bound))
    if missing_w:
        if callee_sig.has_vararg or callee_sig.has_kwarg:
            return BoundCallResult("unresolved_variadic", reason=f"Witness key(s) {missing_w} bound via variadics")
        return BoundCallResult("unknown_witness_param", reason=f"Witness key(s) {missing_w} absent from callee signature")
    return BoundCallResult("ok", bound_args=bound, default_bound_params=frozenset(def_bound))


def validate_caller_accepts_candidate(caller_sig: CalleeSignature | None, cand: dict[str, Any]) -> tuple[bool, str]:
    """Verify candidate kwargs invoke `caller_sig` cleanly under worker dispatch semantics."""
    if caller_sig is None:
        return False, "Caller signature unavailable"
    if caller_sig.is_method:
        if caller_sig.method_kind == "instance":
            return False, f"Unsupported instance method '{caller_sig.owner_class}.{caller_sig.name}' requires receiver construction"
        if caller_sig.method_kind not in ("classmethod", "staticmethod") or not caller_sig.owner_class:
            return False, f"Unsupported method '{caller_sig.name}' missing class dispatch metadata"
    if caller_sig.posonly_params or caller_sig.has_vararg or caller_sig.has_kwarg:
        return False, "Caller uses unsupported positional-only or variadic parameters for keyword worker dispatch"
    allowed = set(caller_sig.all_named_params)
    unknown = sorted(set(cand) - allowed)
    if unknown:
        return False, f"Candidate keys {unknown} rejected by caller signature"
    req = [p for p in allowed if p not in caller_sig.pure_defaults]
    missing = sorted(p for p in req if p not in cand)
    if missing:
        return False, f"Candidate omits required caller parameters {missing}"
    return True, ""
