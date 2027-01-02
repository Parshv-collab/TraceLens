"""Function and module statement scanner for Stage 3.1 P2 effect analysis."""

from __future__ import annotations

import ast
import builtins
from dataclasses import dataclass, field

from tracelens.semantic.effect_bindings import (
    ModuleBindings,
    assign_names,
    bind_import_node,
    dotted_name,
    is_write_open_call,
    resolve_dotted,
)
from tracelens.semantic.effect_rules import (
    DANGEROUS_IO_METHODS,
    DANGEROUS_MODULES,
    DANGEROUS_NETWORK_METHODS,
    MUTATING_CONTAINER_METHODS,
    SAFE_TOP_CONSTRUCTORS,
    EffectFinding,
    EffectKind,
    classify_target_call,
)

_BUILTINS: frozenset[str] = frozenset(dir(builtins))


@dataclass
class _ScanState:
    mb: ModuleBindings
    owner: str
    top_mode: bool
    env: dict[str, str]
    local_vars: set[str]
    nested_defs: set[str] = field(default_factory=set)
    globals_decl: set[str] = field(default_factory=set)
    pure_bufs: set[str] = field(default_factory=set)
    out: list[EffectFinding] = field(default_factory=list)
    callees: set[str] = field(default_factory=set)


def _is_main_or_typecheck_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Compare) and isinstance(test.left, ast.Name) and test.left.id == "__name__":
        return any(isinstance(c, ast.Constant) and c.value == "__main__" for c in test.comparators)
    return False


def _scan_call_node(call: ast.Call, st: _ScanState) -> None:
    ln = getattr(call, "lineno", 0)
    if is_write_open_call(call, st.env):
        kind = EffectKind.IMPORT_EFFECT if st.top_mode else EffectKind.EXTERNAL_IO
        st.out.append(EffectFinding(kind, "call:open(write)", st.owner, (st.owner,), ln))
        return
    if isinstance(call.func, ast.Subscript):
        st.out.append(EffectFinding(EffectKind.UNRESOLVED_DYNAMIC, "subscript_dispatch", st.owner, (st.owner,), ln))
        return
    dname = dotted_name(call.func)
    if dname is None:
        if isinstance(call.func, ast.Attribute):
            _check_method_call(call.func.attr, call.func.value, st, ln)
        else:
            st.out.append(EffectFinding(EffectKind.UNRESOLVED_DYNAMIC, "dynamic_call", st.owner, (st.owner,), ln))
        return
    _resolve_static_call(call, dname, st, ln)


def _is_safe_local_getattr_call(call: ast.Call, resolved: str, st: _ScanState) -> str | None:
    """Permit `getattr`/`hasattr` on local objects/self inside OsSandbox while blocking module sinks."""
    if resolved not in ("getattr", "builtins.getattr", "hasattr", "builtins.hasattr"):
        return None
    if not call.args or not isinstance(call.args[0], ast.Name):
        return None
    target_var = call.args[0].id
    target_resolved = st.env.get(target_var, target_var)
    top = target_resolved.split(".", 1)[0]
    if top in DANGEROUS_MODULES or top in {"os", "sys", "builtins", "importlib"}:
        return None
    if target_var in ("self", "cls") or target_var in st.local_vars:
        return target_var
    return None


def _resolve_static_call(call: ast.Call, dname: str, st: _ScanState, ln: int) -> None:
    resolved = resolve_dotted(dname, st.env)
    if st.top_mode and resolved in SAFE_TOP_CONSTRUCTORS:
        return
    if safe_var := _is_safe_local_getattr_call(call, resolved, st):
        fn_short = resolved.rsplit(".", 1)[-1]
        st.out.append(EffectFinding(EffectKind.UNRESOLVED_DYNAMIC, f"introspect:{fn_short}({safe_var})", st.owner, (st.owner,), ln))
        return
    if hit := classify_target_call(resolved):
        kind, lbl = hit
        eff_k = EffectKind.IMPORT_EFFECT if (st.top_mode and kind == EffectKind.EXTERNAL_IO) else kind
        st.out.append(EffectFinding(eff_k, lbl, st.owner, (st.owner,), ln))
        return
    root = dname.split(".", 1)[0]
    if isinstance(call.func, ast.Name) and root in st.mb.local_fns and root not in (st.local_vars - set(st.mb.local_fns)):
        st.callees.add(root)
        return
    if isinstance(call.func, ast.Name) and root in st.nested_defs:
        return
    if isinstance(call.func, ast.Name) and "." in resolved:
        mod_part, fn_part = resolved.rsplit(".", 1)
        st.callees.add(f"{mod_part}:{fn_part}")
        return
    if isinstance(call.func, ast.Attribute):
        _check_method_call(call.func.attr, call.func.value, st, ln, resolved=resolved)
    elif root in st.local_vars or (root in st.env and "." not in resolved and resolved not in _BUILTINS):
        lbl = f"callback:{root}" if root in st.local_vars else f"unresolved:{resolved}"
        st.out.append(EffectFinding(EffectKind.UNRESOLVED_DYNAMIC, lbl, st.owner, (st.owner,), ln))
    elif st.top_mode and root not in _BUILTINS and resolved not in st.mb.local_fns:
        st.out.append(EffectFinding(EffectKind.UNRESOLVED_DYNAMIC, f"top_call:{resolved}", st.owner, (st.owner,), ln))


def _check_method_call(attr: str, base_node: ast.AST, st: _ScanState, ln: int, resolved: str = "") -> None:
    bname = dotted_name(base_node)
    if attr in ("write", "writelines") and bname and bname.split(".", 1)[0] in st.pure_bufs:
        return
    eff_io = EffectKind.IMPORT_EFFECT if st.top_mode else EffectKind.EXTERNAL_IO
    if attr in DANGEROUS_IO_METHODS:
        st.out.append(EffectFinding(eff_io, f"method:.{attr}", st.owner, (st.owner,), ln))
        return
    res_top = resolved.split(".", 1)[0] if resolved else ""
    if attr in DANGEROUS_NETWORK_METHODS and res_top in DANGEROUS_MODULES | {"urllib"}:
        st.out.append(EffectFinding(eff_io, f"call:{resolved}", st.owner, (st.owner,), ln))
        return
    if bname:
        rb = resolve_dotted(bname, st.env)
        broot = bname.split(".", 1)[0]
        is_mut_call = attr in MUTATING_CONTAINER_METHODS
        is_nonlocal = rb.startswith("os.environ") or rb.startswith("sys.") or (broot not in st.local_vars and broot not in _BUILTINS)
        if is_mut_call and is_nonlocal:
            st.out.append(EffectFinding(EffectKind.GLOBAL_MUTATION, f"mutate:{rb}.{attr}", st.owner, (st.owner,), ln))


def _record_target_write(tgt: ast.AST, st: _ScanState, ln: int) -> None:
    if isinstance(tgt, ast.Name):
        if tgt.id in st.globals_decl:
            st.out.append(EffectFinding(EffectKind.GLOBAL_MUTATION, f"global:{tgt.id}", st.owner, (st.owner,), ln))
        return
    if isinstance(tgt, (ast.Attribute, ast.Subscript)):
        cur: ast.AST = tgt.value
        while isinstance(cur, (ast.Attribute, ast.Subscript)):
            cur = cur.value
        if isinstance(cur, ast.Name):
            rb = resolve_dotted(cur.id, st.env)
            if cur.id in st.globals_decl or rb.startswith(("os.environ", "sys.")) or (cur.id in st.mb.top_vars and cur.id not in st.local_vars):
                st.out.append(EffectFinding(EffectKind.GLOBAL_MUTATION, f"mutate:{rb}", st.owner, (st.owner,), ln))
    elif isinstance(tgt, (ast.Tuple, ast.List)):
        for e in tgt.elts:
            _record_target_write(e, st, ln)


def _walk_expr_sinks(expr: ast.AST, st: _ScanState) -> None:
    for node in ast.walk(expr):
        if isinstance(node, ast.Call):
            _scan_call_node(node, st)


def scan_stmts_effects(
    stmts: list[ast.stmt], mb: ModuleBindings, *, owner_sym: str, local_params: set[str], top_mode: bool = False,
) -> tuple[list[EffectFinding], set[str]]:
    """Scan a single function/module statement list without descending into unrelated sibling defs."""
    st = _ScanState(mb=mb, owner=owner_sym, top_mode=top_mode, env=dict(mb.aliases), local_vars=set(local_params))
    if top_mode:
        for star_mod in mb.star_imports:
            if star_mod.split(".", 1)[0] in DANGEROUS_MODULES | {"os", "sys"}:
                st.out.append(EffectFinding(EffectKind.IMPORT_EFFECT, f"from:{star_mod}*", owner_sym, (owner_sym,), 1))
    _visit_stmt_list(stmts, st)
    return st.out, st.callees


def _visit_stmt_list(body: list[ast.stmt], st: _ScanState) -> None:
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not st.top_mode:
                st.local_vars.add(node.name)
                st.nested_defs.add(node.name)
            for dec in node.decorator_list:
                _walk_expr_sinks(dec, st)
            if not st.top_mode:
                _visit_stmt_list(node.body, st)
            continue
        _visit_single_stmt(node, st)


def _handle_assign_stmt(node: ast.Assign, st: _ScanState, ln: int) -> None:
    _walk_expr_sinks(node.value, st)
    rhs = dotted_name(node.value)
    is_buf = isinstance(node.value, ast.Call) and (cd := dotted_name(node.value.func)) and resolve_dotted(cd, st.env) in ("io.StringIO", "io.BytesIO", "StringIO", "BytesIO")
    for t in node.targets:
        _record_target_write(t, st, ln)
        if isinstance(t, ast.Name) and t.id not in st.globals_decl:
            st.local_vars.add(t.id)
            if rhs:
                st.env[t.id] = resolve_dotted(rhs, st.env)
            if is_buf:
                st.pure_bufs.add(t.id)
        else:
            st.local_vars.update(n for n in assign_names(t) if n not in st.globals_decl)


def _visit_single_stmt(node: ast.stmt, st: _ScanState) -> None:
    ln = getattr(node, "lineno", 0)
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        bind_import_node(node, st.env, [])
    elif isinstance(node, (ast.Global, ast.Nonlocal)):
        st.globals_decl.update(node.names)
    elif isinstance(node, ast.Assign):
        _handle_assign_stmt(node, st, ln)
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        if getattr(node, "value", None) is not None:
            _walk_expr_sinks(node.value, st)  # type: ignore[arg-type]
        _record_target_write(node.target, st, ln)
        st.local_vars.update(n for n in assign_names(node.target) if n not in st.globals_decl)
    elif isinstance(node, ast.Delete):
        for t in node.targets:
            _record_target_write(t, st, ln)
    elif isinstance(node, (ast.If, ast.While, ast.For, ast.AsyncFor)):
        _visit_control_stmt(node, st)
    elif isinstance(node, (ast.With, ast.AsyncWith, ast.Try)):
        _visit_compound(node, st)
    else:
        _walk_expr_sinks(node, st)


def _visit_control_stmt(node: ast.If | ast.While | ast.For | ast.AsyncFor, st: _ScanState) -> None:
    if st.top_mode and isinstance(node, ast.If) and _is_main_or_typecheck_guard(node.test):
        return
    for fld in ("test", "iter"):
        if (expr := getattr(node, fld, None)) is not None:
            _walk_expr_sinks(expr, st)
    if isinstance(node, (ast.For, ast.AsyncFor)):
        st.local_vars.update(assign_names(node.target))
    _visit_stmt_list(node.body, st)
    _visit_stmt_list(node.orelse, st)


def _visit_compound(node: ast.With | ast.AsyncWith | ast.Try, st: _ScanState) -> None:
    if isinstance(node, (ast.With, ast.AsyncWith)):
        for item in node.items:
            _walk_expr_sinks(item.context_expr, st)
            if item.optional_vars is not None:
                st.local_vars.update(assign_names(item.optional_vars))
        _visit_stmt_list(node.body, st)
        return
    _visit_stmt_list(node.body, st)
    for h in node.handlers:
        if h.type is not None:
            _walk_expr_sinks(h.type, st)
        if h.name:
            st.local_vars.add(h.name)
        _visit_stmt_list(h.body, st)
    _visit_stmt_list(node.orelse, st)
    _visit_stmt_list(node.finalbody, st)
