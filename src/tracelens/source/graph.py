"""Cross-file symbol graph, import/call/inheritance resolution, and change impact analysis (Department A)."""

from __future__ import annotations

import ast
import builtins
from collections import deque
from dataclasses import dataclass
import os
import pathlib
from typing import Any

from tracelens.security import sha256_json
from tracelens.source.discovery import iter_project_python_files
from tracelens.source.git_scope import is_test_file

_BUILTINS: frozenset[str] = frozenset(dir(builtins))


@dataclass(frozen=True)
class SymbolInfo:
    """Static symbol descriptor with inheritance, call, definition, and reference metadata."""

    qualname: str
    kind: str  # module|class|function|method|variable
    file: str
    lineno: int
    end_lineno: int
    bases: tuple[str, ...] = ()
    calls: tuple[str, ...] = ()
    refs: tuple[str, ...] = ()
    defs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "qualname": self.qualname,
            "kind": self.kind,
            "file": self.file,
            "lineno": self.lineno,
            "end_lineno": self.end_lineno,
            "bases": list(self.bases),
            "calls": list(self.calls),
            "refs": list(self.refs),
            "defs": list(self.defs),
        }


@dataclass(frozen=True)
class ProjectGraph:
    """Project-wide symbol, import, inheritance, and conservative call graph."""

    repo_root: str
    symbols: dict[str, SymbolInfo]
    imports: dict[str, tuple[str, ...]]
    call_edges: tuple[tuple[str, str, str], ...]
    class_bases: dict[str, tuple[str, ...]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_root": self.repo_root,
            "symbols": {k: v.to_dict() for k, v in sorted(self.symbols.items())},
            "imports": {k: list(v) for k, v in sorted(self.imports.items())},
            "call_edges": [list(e) for e in self.call_edges],
            "class_bases": {k: list(v) for k, v in sorted(self.class_bases.items())},
        }


@dataclass(frozen=True)
class ChangeImpact:
    """Transitive reverse-dependency impact of changed files and symbols."""

    changed_files: tuple[str, ...]
    directly_changed_symbols: tuple[str, ...]
    affected_symbols: tuple[str, ...]
    affected_files: tuple[str, ...]
    affected_tests: tuple[str, ...]
    impact_paths: dict[str, list[str]]
    evidence_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed_files": list(self.changed_files),
            "directly_changed_symbols": list(self.directly_changed_symbols),
            "affected_symbols": list(self.affected_symbols),
            "affected_files": list(self.affected_files),
            "affected_tests": list(self.affected_tests),
            "impact_paths": {k: list(v) for k, v in sorted(self.impact_paths.items())},
            "evidence_id": self.evidence_id,
        }


def _file_to_module_name(rel_path: str) -> tuple[str, bool]:
    """Convert a normalized relative .py path to (module_qualname, is_package_init)."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        mod = norm[: -len("/__init__.py")].replace("/", ".")
        return mod, True
    if norm == "__init__.py":
        return "__init__", True
    if norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", "."), False


def _resolve_relative_base(mod_name: str, is_pkg: bool, level: int, target_mod: str | None) -> str:
    parts = mod_name.split(".") if mod_name else []
    if not is_pkg and parts:
        parts = parts[:-1]
    # level == 1 stays in current package; level > 1 walks up (level - 1) packages.
    pops = max(0, level - 1)
    if pops > 0:
        parts = parts[: max(0, len(parts) - pops)]
    if target_mod:
        return ".".join([*parts, target_mod]) if parts else target_mod
    return ".".join(parts)


def _assign_target_names(target: ast.AST) -> list[str]:
    names: list[str] = []
    if isinstance(target, ast.Name):
        names.append(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            names.extend(_assign_target_names(elt))
    elif isinstance(target, ast.Starred):
        names.extend(_assign_target_names(target.value))
    return names


def _collect_local_defs_and_refs(
    stmts: list[ast.stmt],
    params: list[str] | None = None,
) -> tuple[set[str], list[str]]:
    """Collect local variable definitions and raw identifier/attribute references (without descending into nested defs)."""
    defs: set[str] = set(params or ())
    refs: list[str] = []

    def _visit_expr(node: ast.AST) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.Name):
                if isinstance(child.ctx, ast.Load):
                    refs.append(child.id)
                elif isinstance(child.ctx, ast.Store):
                    defs.add(child.id)
            elif isinstance(child, ast.NamedExpr):
                defs.add(child.target.id)

    def _walk_stmts(body: list[ast.stmt]) -> None:
        for st in body:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defs.add(st.name)
                continue
            if isinstance(st, ast.Assign):
                _visit_expr(st.value)
                for tgt in st.targets:
                    defs.update(_assign_target_names(tgt))
            elif isinstance(st, ast.AnnAssign):
                if st.value is not None:
                    _visit_expr(st.value)
                defs.update(_assign_target_names(st.target))
            elif isinstance(st, ast.AugAssign):
                _visit_expr(st.value)
                if isinstance(st.target, ast.Name):
                    refs.append(st.target.id)
                    defs.add(st.target.id)
            elif isinstance(st, ast.For):
                _visit_expr(st.iter)
                defs.update(_assign_target_names(st.target))
                _walk_stmts(st.body)
                _walk_stmts(st.orelse)
            elif isinstance(st, ast.AsyncFor):
                _visit_expr(st.iter)
                defs.update(_assign_target_names(st.target))
                _walk_stmts(st.body)
                _walk_stmts(st.orelse)
            elif isinstance(st, ast.With):
                for item in st.items:
                    _visit_expr(item.context_expr)
                    if item.optional_vars is not None:
                        defs.update(_assign_target_names(item.optional_vars))
                _walk_stmts(st.body)
            elif isinstance(st, ast.AsyncWith):
                for item in st.items:
                    _visit_expr(item.context_expr)
                    if item.optional_vars is not None:
                        defs.update(_assign_target_names(item.optional_vars))
                _walk_stmts(st.body)
            elif isinstance(st, ast.If):
                _visit_expr(st.test)
                _walk_stmts(st.body)
                _walk_stmts(st.orelse)
            elif isinstance(st, ast.While):
                _visit_expr(st.test)
                _walk_stmts(st.body)
                _walk_stmts(st.orelse)
            elif isinstance(st, ast.Try):
                _walk_stmts(st.body)
                for h in st.handlers:
                    if h.type is not None:
                        _visit_expr(h.type)
                    if h.name:
                        defs.add(h.name)
                    _walk_stmts(h.body)
                _walk_stmts(st.orelse)
                _walk_stmts(st.finalbody)
            elif isinstance(st, (ast.Import, ast.ImportFrom)):
                for alias in st.names:
                    if alias.name != "*":
                        defs.add(alias.asname or alias.name.split(".")[0])
            else:
                _visit_expr(st)

    _walk_stmts(stmts)
    return defs, refs


def _fn_param_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    names = [a.arg for a in node.args.posonlyargs]
    names.extend(a.arg for a in node.args.args)
    if node.args.vararg:
        names.append(node.args.vararg.arg)
    names.extend(a.arg for a in node.args.kwonlyargs)
    if node.args.kwarg:
        names.append(node.args.kwarg.arg)
    return names


def _resolve_expr_to_symbol(
    expr: ast.AST,
    mod_name: str,
    env: dict[str, str],
    symbols: dict[str, SymbolInfo],
) -> str | None:
    if isinstance(expr, ast.Name):
        local_q = f"{mod_name}:{expr.id}"
        if local_q in symbols:
            return local_q
        if expr.id in env:
            return env[expr.id]
        return None
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        base_name = expr.value.id
        target_mod = env.get(base_name)
        if target_mod and f"{target_mod}:{expr.attr}" in symbols:
            return f"{target_mod}:{expr.attr}"
        if target_mod and f"{target_mod}.{expr.attr}" in symbols:
            return f"{target_mod}.{expr.attr}"
    return None


def build_project_graph(
    project_dir: str,
    files: dict[str, str] | None = None,
) -> ProjectGraph:
    """Build a project-wide symbol, import, inheritance, and conservative call graph."""
    root_real = os.path.realpath(project_dir) if os.path.exists(project_dir) else str(project_dir)
    file_sources: dict[str, str] = {}

    if files is not None:
        for k, v in sorted(files.items()):
            file_sources[k.replace("\\", "/")] = v
    else:
        root_real, py_files = iter_project_python_files(project_dir)
        for rel_path, full_path in py_files:
            file_sources[rel_path] = pathlib.Path(full_path).read_text(encoding="utf-8", errors="replace")

    # Map files <-> module names.
    file_to_mod: dict[str, tuple[str, bool]] = {}
    mod_to_file: dict[str, str] = {}
    trees: dict[str, ast.Module | None] = {}

    for rel_path, src in sorted(file_sources.items()):
        mod_name, is_pkg = _file_to_module_name(rel_path)
        if mod_name in mod_to_file and not rel_path.startswith("src/"):
            # Keep src/ mapping priority if collision, else disambiguate.
            pass
        else:
            mod_to_file[mod_name] = rel_path
        file_to_mod[rel_path] = (mod_name, is_pkg)
        try:
            trees[rel_path] = ast.parse(src, rel_path)
        except (SyntaxError, RecursionError, ValueError):
            trees[rel_path] = None

    # Pass 1: Collect symbol definitions.
    raw_symbols: dict[str, SymbolInfo] = {}
    # Store AST nodes for call/class/def-use passes.
    fn_nodes: dict[str, tuple[str, str | None, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    cls_nodes: dict[str, tuple[str, ast.ClassDef]] = {}
    mod_stmts: dict[str, tuple[str, list[ast.stmt]]] = {}

    for rel_path in sorted(file_sources):
        mod_name, _ = file_to_mod[rel_path]
        src = file_sources[rel_path]
        n_lines = max(1, len(src.splitlines()))
        raw_symbols[mod_name] = SymbolInfo(
            qualname=mod_name,
            kind="module",
            file=rel_path,
            lineno=1,
            end_lineno=n_lines,
        )
        tree = trees[rel_path]
        if tree is None:
            continue
        mod_stmts[mod_name] = (rel_path, tree.body)

        def _collect_block(stmts: list[ast.stmt], cls_prefix: str | None) -> None:
            for st in stmts:
                end_ln = getattr(st, "end_lineno", getattr(st, "lineno", 1)) or getattr(st, "lineno", 1)
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if cls_prefix:
                        qn = f"{mod_name}:{cls_prefix}.{st.name}"
                        kind = "method"
                        cls_q = f"{mod_name}:{cls_prefix}"
                    else:
                        qn = f"{mod_name}:{st.name}"
                        kind = "function"
                        cls_q = None
                    raw_symbols[qn] = SymbolInfo(
                        qualname=qn,
                        kind=kind,
                        file=rel_path,
                        lineno=st.lineno,
                        end_lineno=end_ln,
                    )
                    fn_nodes[qn] = (mod_name, cls_q, st)
                elif isinstance(st, ast.ClassDef):
                    next_prefix = f"{cls_prefix}.{st.name}" if cls_prefix else st.name
                    qn = f"{mod_name}:{next_prefix}"
                    raw_symbols[qn] = SymbolInfo(
                        qualname=qn,
                        kind="class",
                        file=rel_path,
                        lineno=st.lineno,
                        end_lineno=end_ln,
                    )
                    cls_nodes[qn] = (mod_name, st)
                    _collect_block(st.body, next_prefix)
                elif cls_prefix is None:
                    if isinstance(st, ast.Assign):
                        for tgt in st.targets:
                            for vname in _assign_target_names(tgt):
                                vq = f"{mod_name}:{vname}"
                                if vq not in raw_symbols:
                                    raw_symbols[vq] = SymbolInfo(
                                        qualname=vq,
                                        kind="variable",
                                        file=rel_path,
                                        lineno=st.lineno,
                                        end_lineno=end_ln,
                                    )
                    elif isinstance(st, ast.AnnAssign):
                        for vname in _assign_target_names(st.target):
                            vq = f"{mod_name}:{vname}"
                            if vq not in raw_symbols:
                                raw_symbols[vq] = SymbolInfo(
                                    qualname=vq,
                                    kind="variable",
                                    file=rel_path,
                                    lineno=st.lineno,
                                    end_lineno=end_ln,
                                )

        _collect_block(tree.body, None)

    # Pass 2: Resolve module imports (two iterations to follow package __init__.py re-exports).
    mod_envs: dict[str, dict[str, str]] = {m: {} for m in mod_to_file}
    mod_imports: dict[str, set[str]] = {m: set() for m in mod_to_file}

    for _pass in range(2):
        for rel_path in sorted(file_sources):
            mod_name, is_pkg = file_to_mod[rel_path]
            tree = trees[rel_path]
            if tree is None:
                continue
            env = mod_envs.setdefault(mod_name, {})
            imps = mod_imports.setdefault(mod_name, set())

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        bound = alias.asname or alias.name.split(".")[0]
                        if alias.name in mod_to_file:
                            imps.add(alias.name)
                            if alias.asname:
                                env[bound] = alias.name
                            else:
                                top = alias.name.split(".")[0]
                                if top in mod_to_file:
                                    env[top] = top
                                env[alias.name] = alias.name
                        else:
                            env[bound] = f"external:{alias.name}"
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        target_mod = _resolve_relative_base(mod_name, is_pkg, node.level, node.module)
                    else:
                        target_mod = node.module or ""

                    if not target_mod:
                        continue
                    if target_mod in mod_to_file:
                        imps.add(target_mod)

                    for alias in node.names:
                        if alias.name == "*":
                            if target_mod in mod_to_file:
                                prefix = f"{target_mod}:"
                                for sq in raw_symbols:
                                    if sq.startswith(prefix) and "." not in sq[len(prefix) :]:
                                        sym_short = sq[len(prefix) :]
                                        env[sym_short] = sq
                                        imps.add(sq)
                            continue
                        bound = alias.asname or alias.name
                        sym_cand = f"{target_mod}:{alias.name}"
                        submod_cand = f"{target_mod}.{alias.name}"
                        if sym_cand in raw_symbols:
                            env[bound] = sym_cand
                            imps.add(sym_cand)
                        elif submod_cand in mod_to_file:
                            env[bound] = submod_cand
                            imps.add(submod_cand)
                        elif alias.name in mod_envs.get(target_mod, {}):
                            resolved = mod_envs[target_mod][alias.name]
                            env[bound] = resolved
                            if not resolved.startswith("external:"):
                                imps.add(resolved)
                        elif target_mod in mod_to_file:
                            env[bound] = sym_cand
                            imps.add(target_mod)
                        else:
                            env[bound] = f"external:{target_mod}.{alias.name}"

    # Pass 3: Resolve class inheritance bases.
    class_bases: dict[str, tuple[str, ...]] = {}
    for cls_q, (mod_name, cls_node) in sorted(cls_nodes.items()):
        env = mod_envs.get(mod_name, {})
        resolved_bases: list[str] = []
        for base in cls_node.bases:
            sym = _resolve_expr_to_symbol(base, mod_name, env, raw_symbols)
            if sym and sym in raw_symbols:
                resolved_bases.append(sym)
            elif sym and sym.startswith("external:"):
                resolved_bases.append(sym)
            else:
                try:
                    resolved_bases.append(ast.unparse(base))
                except Exception:
                    resolved_bases.append("unresolved")
        class_bases[cls_q] = tuple(resolved_bases)

    def _class_mro_candidates(cls_q: str) -> list[str]:
        visited: set[str] = set()
        order: list[str] = []
        q = deque([cls_q])
        while q:
            cur = q.popleft()
            if cur in visited or cur not in raw_symbols:
                continue
            visited.add(cur)
            order.append(cur)
            for b in class_bases.get(cur, ()):
                if b not in visited:
                    q.append(b)
        return order

    def _lookup_method(cls_q: str, method_name: str, skip_self: bool = False) -> tuple[str, str] | None:
        mro = _class_mro_candidates(cls_q)
        for idx, c in enumerate(mro):
            if skip_self and idx == 0:
                continue
            cand = f"{c}.{method_name}"
            if cand in raw_symbols:
                if idx == 0:
                    return cand, "self_method"
                return cand, "inherited_method"
        return None

    # Infer self.attr types from class method annotations & constructor assignments.
    class_attr_types: dict[str, dict[str, str]] = {}
    for fn_q, (mod_name, cls_q, fn_node) in sorted(fn_nodes.items()):
        if cls_q is None:
            continue
        env = mod_envs.get(mod_name, {})
        param_types: dict[str, str] = {}
        for arg in [*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs]:
            if arg.annotation is not None:
                sym = _resolve_expr_to_symbol(arg.annotation, mod_name, env, raw_symbols)
                if sym and sym in raw_symbols and raw_symbols[sym].kind == "class":
                    param_types[arg.arg] = sym

        attrs = class_attr_types.setdefault(cls_q, {})
        for node in ast.walk(fn_node):
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Attribute):
                if isinstance(node.target.value, ast.Name) and node.target.value.id == "self":
                    sym = _resolve_expr_to_symbol(node.annotation, mod_name, env, raw_symbols)
                    if sym and sym in raw_symbols and raw_symbols[sym].kind == "class":
                        attrs[node.target.attr] = sym
            elif isinstance(node, ast.Assign):
                rhs_type: str | None = None
                if isinstance(node.value, ast.Name) and node.value.id in param_types:
                    rhs_type = param_types[node.value.id]
                elif isinstance(node.value, ast.Call):
                    csym = _resolve_expr_to_symbol(node.value.func, mod_name, env, raw_symbols)
                    if csym and csym in raw_symbols and raw_symbols[csym].kind == "class":
                        rhs_type = csym
                if rhs_type:
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                            attrs[tgt.attr] = rhs_type

    # Pass 4: Conservative call graph + def/ref tracking.
    call_edges_set: set[tuple[str, str, str]] = set()
    final_symbols: dict[str, SymbolInfo] = {}

    def _analyze_calls_in_stmts(
        caller_q: str,
        mod_name: str,
        cls_q: str | None,
        stmts: list[ast.stmt],
        local_names: set[str],
        init_local_types: dict[str, str],
    ) -> list[str]:
        env = mod_envs.get(mod_name, {})
        local_types = dict(init_local_types)
        calls_list: list[str] = []

        # Collect simple constructor local var types (`x = Cls(...)`).
        for st in stmts:
            for sub in ast.walk(st):
                if isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(sub, ast.Assign) and isinstance(sub.value, ast.Call):
                    csym = _resolve_expr_to_symbol(sub.value.func, mod_name, env, raw_symbols)
                    if csym and csym in raw_symbols and raw_symbols[csym].kind == "class":
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                local_types[tgt.id] = csym
                elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name):
                    sym = _resolve_expr_to_symbol(sub.annotation, mod_name, env, raw_symbols)
                    if sym and sym in raw_symbols and raw_symbols[sym].kind == "class":
                        local_types[sub.target.id] = sym

        def _walk_expr_calls(node: ast.AST) -> None:
            for sub in ast.walk(node):
                if not isinstance(sub, ast.Call):
                    continue
                func = sub.func
                if isinstance(func, ast.Name):
                    fname = func.id
                    local_cand = f"{mod_name}:{fname}"
                    is_local_var = fname in local_names
                    if not is_local_var and local_cand in raw_symbols:
                        if raw_symbols[local_cand].kind == "class":
                            init_q = f"{local_cand}.__init__"
                            calls_list.append(local_cand)
                            call_edges_set.add((caller_q, local_cand, "local_class"))
                            if init_q in raw_symbols:
                                calls_list.append(init_q)
                                call_edges_set.add((caller_q, init_q, "local_class"))
                        else:
                            calls_list.append(local_cand)
                            call_edges_set.add((caller_q, local_cand, "local"))
                    elif not is_local_var and fname in env:
                        tgt = env[fname]
                        if tgt in raw_symbols:
                            if raw_symbols[tgt].kind == "class":
                                init_q = f"{tgt}.__init__"
                                calls_list.append(tgt)
                                call_edges_set.add((caller_q, tgt, "imported"))
                                if init_q in raw_symbols:
                                    calls_list.append(init_q)
                                    call_edges_set.add((caller_q, init_q, "imported"))
                            else:
                                calls_list.append(tgt)
                                call_edges_set.add((caller_q, tgt, "imported"))
                        elif tgt.startswith("external:"):
                            calls_list.append(tgt)
                            call_edges_set.add((caller_q, tgt, "external"))
                        else:
                            calls_list.append("unresolved")
                            call_edges_set.add((caller_q, "unresolved", "unresolved"))
                    elif fname in _BUILTINS and fname not in local_names:
                        bname = f"builtin:{fname}"
                        calls_list.append(bname)
                        call_edges_set.add((caller_q, bname, "builtin"))
                    else:
                        calls_list.append("unresolved")
                        call_edges_set.add((caller_q, "unresolved", "unresolved"))

                elif isinstance(func, ast.Attribute):
                    attr = func.attr
                    val = func.value
                    # Case 1: super().method()
                    if (
                        isinstance(val, ast.Call)
                        and isinstance(val.func, ast.Name)
                        and val.func.id == "super"
                        and cls_q is not None
                    ):
                        hit = _lookup_method(cls_q, attr, skip_self=True)
                        if hit:
                            tgt, _ = hit
                            calls_list.append(tgt)
                            call_edges_set.add((caller_q, tgt, "super_method"))
                        else:
                            calls_list.append("unresolved")
                            call_edges_set.add((caller_q, "unresolved", "unresolved"))
                    # Case 2: self.method() or cls.method()
                    elif isinstance(val, ast.Name) and val.id in ("self", "cls") and cls_q is not None:
                        hit = _lookup_method(cls_q, attr, skip_self=False)
                        if hit:
                            tgt, rkind = hit
                            calls_list.append(tgt)
                            call_edges_set.add((caller_q, tgt, rkind))
                        else:
                            calls_list.append("unresolved")
                            call_edges_set.add((caller_q, "unresolved", "unresolved"))
                    # Case 3: self.attr.method()
                    elif (
                        isinstance(val, ast.Attribute)
                        and isinstance(val.value, ast.Name)
                        and val.value.id == "self"
                        and cls_q is not None
                    ):
                        attr_cls: str | None = None
                        for c_anc in _class_mro_candidates(cls_q):
                            if val.attr in class_attr_types.get(c_anc, {}):
                                attr_cls = class_attr_types[c_anc][val.attr]
                                break
                        if attr_cls:
                            hit = _lookup_method(attr_cls, attr, skip_self=False)
                            if hit:
                                tgt, _ = hit
                                calls_list.append(tgt)
                                call_edges_set.add((caller_q, tgt, "self_attr_method"))
                            else:
                                calls_list.append("unresolved")
                                call_edges_set.add((caller_q, "unresolved", "unresolved"))
                        else:
                            calls_list.append("unresolved")
                            call_edges_set.add((caller_q, "unresolved", "unresolved"))
                    # Case 4: mod.func() or Cls.method() or typed_local.method()
                    elif isinstance(val, ast.Name):
                        bname = val.id
                        if bname in local_types:
                            hit = _lookup_method(local_types[bname], attr, skip_self=False)
                            if hit:
                                tgt, _ = hit
                                calls_list.append(tgt)
                                call_edges_set.add((caller_q, tgt, "local_var_method"))
                            else:
                                calls_list.append("unresolved")
                                call_edges_set.add((caller_q, "unresolved", "unresolved"))
                        elif f"{mod_name}:{bname}" in raw_symbols and raw_symbols[f"{mod_name}:{bname}"].kind == "class":
                            hit = _lookup_method(f"{mod_name}:{bname}", attr, skip_self=False)
                            if hit:
                                tgt, _ = hit
                                calls_list.append(tgt)
                                call_edges_set.add((caller_q, tgt, "class_method"))
                            else:
                                calls_list.append("unresolved")
                                call_edges_set.add((caller_q, "unresolved", "unresolved"))
                        elif bname in env:
                            target = env[bname]
                            if target in raw_symbols and raw_symbols[target].kind == "class":
                                hit = _lookup_method(target, attr, skip_self=False)
                                if hit:
                                    tgt, _ = hit
                                    calls_list.append(tgt)
                                    call_edges_set.add((caller_q, tgt, "class_method"))
                                else:
                                    calls_list.append("unresolved")
                                    call_edges_set.add((caller_q, "unresolved", "unresolved"))
                            elif target in mod_to_file:
                                cand = f"{target}:{attr}"
                                submod = f"{target}.{attr}"
                                if cand in raw_symbols:
                                    calls_list.append(cand)
                                    call_edges_set.add((caller_q, cand, "module_attr"))
                                elif submod in mod_to_file:
                                    calls_list.append(submod)
                                    call_edges_set.add((caller_q, submod, "module_attr"))
                                else:
                                    calls_list.append("unresolved")
                                    call_edges_set.add((caller_q, "unresolved", "unresolved"))
                            elif target.startswith("external:"):
                                ext = f"{target}.{attr}"
                                calls_list.append(ext)
                                call_edges_set.add((caller_q, ext, "external"))
                            else:
                                calls_list.append("unresolved")
                                call_edges_set.add((caller_q, "unresolved", "unresolved"))
                        else:
                            calls_list.append("unresolved")
                            call_edges_set.add((caller_q, "unresolved", "unresolved"))
                    else:
                        calls_list.append("unresolved")
                        call_edges_set.add((caller_q, "unresolved", "unresolved"))
                else:
                    calls_list.append("unresolved")
                    call_edges_set.add((caller_q, "unresolved", "unresolved"))

        def _walk_body(body: list[ast.stmt]) -> None:
            for st in body:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                if isinstance(st, (ast.If, ast.While, ast.For, ast.AsyncFor)):
                    for child_field in ("test", "iter"):
                        val = getattr(st, child_field, None)
                        if val is not None:
                            _walk_expr_calls(val)
                    _walk_body(st.body)
                    _walk_body(st.orelse)
                elif isinstance(st, (ast.With, ast.AsyncWith)):
                    for item in st.items:
                        _walk_expr_calls(item.context_expr)
                    _walk_body(st.body)
                elif isinstance(st, ast.Try):
                    _walk_body(st.body)
                    for h in st.handlers:
                        if h.type is not None:
                            _walk_expr_calls(h.type)
                        _walk_body(h.body)
                    _walk_body(st.orelse)
                    _walk_body(st.finalbody)
                else:
                    _walk_expr_calls(st)

        _walk_body(stmts)
        return sorted(set(calls_list))

    def _resolve_refs_list(mod_name: str, raw_refs: list[str], local_defs: set[str]) -> tuple[str, ...]:
        env = mod_envs.get(mod_name, {})
        resolved: set[str] = set()
        for r in raw_refs:
            if f"{mod_name}:{r}" in raw_symbols and r not in (local_defs - {r}):
                resolved.add(f"{mod_name}:{r}")
            elif r in env and r not in local_defs:
                resolved.add(env[r])
            else:
                resolved.add(r)
        return tuple(sorted(resolved))

    # Build final SymbolInfo entries.
    for sym_q, info in sorted(raw_symbols.items()):
        if info.kind in ("function", "method"):
            mod_name, cls_q, fn_node = fn_nodes[sym_q]
            env = mod_envs.get(mod_name, {})
            params = _fn_param_names(fn_node)
            init_types: dict[str, str] = {}
            for arg in [*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs]:
                if arg.annotation is not None:
                    tsym = _resolve_expr_to_symbol(arg.annotation, mod_name, env, raw_symbols)
                    if tsym and tsym in raw_symbols and raw_symbols[tsym].kind == "class":
                        init_types[arg.arg] = tsym
            defs_set, raw_refs = _collect_local_defs_and_refs(fn_node.body, params=params)
            local_only_defs = defs_set - {fn_node.name}
            calls = _analyze_calls_in_stmts(sym_q, mod_name, cls_q, fn_node.body, local_only_defs, init_types)
            refs = _resolve_refs_list(mod_name, raw_refs, defs_set)
            final_symbols[sym_q] = SymbolInfo(
                qualname=info.qualname,
                kind=info.kind,
                file=info.file,
                lineno=info.lineno,
                end_lineno=info.end_lineno,
                bases=(),
                calls=tuple(calls),
                refs=refs,
                defs=tuple(sorted(defs_set)),
            )
        elif info.kind == "class":
            mod_name, cls_node = cls_nodes[sym_q]
            non_method_stmts = [
                st for st in cls_node.body if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            ]
            defs_set, raw_refs = _collect_local_defs_and_refs(non_method_stmts)
            for st in cls_node.body:
                if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    defs_set.add(st.name)
            refs = _resolve_refs_list(mod_name, raw_refs, defs_set)
            final_symbols[sym_q] = SymbolInfo(
                qualname=info.qualname,
                kind="class",
                file=info.file,
                lineno=info.lineno,
                end_lineno=info.end_lineno,
                bases=class_bases.get(sym_q, ()),
                calls=(),
                refs=refs,
                defs=tuple(sorted(defs_set)),
            )
        elif info.kind == "module":
            if sym_q in mod_stmts:
                _, body = mod_stmts[sym_q]
                defs_set, raw_refs = _collect_local_defs_and_refs(body)
                calls = _analyze_calls_in_stmts(sym_q, sym_q, None, body, set(), {})
                refs = _resolve_refs_list(sym_q, raw_refs, set())
                final_symbols[sym_q] = SymbolInfo(
                    qualname=info.qualname,
                    kind="module",
                    file=info.file,
                    lineno=info.lineno,
                    end_lineno=info.end_lineno,
                    bases=(),
                    calls=tuple(calls),
                    refs=refs,
                    defs=tuple(sorted(defs_set)),
                )
            else:
                final_symbols[sym_q] = info
        else:
            final_symbols[sym_q] = info

    return ProjectGraph(
        repo_root=root_real,
        symbols=final_symbols,
        imports={k: tuple(sorted(v)) for k, v in sorted(mod_imports.items())},
        call_edges=tuple(sorted(call_edges_set)),
        class_bases=class_bases,
    )


def compute_change_impact(
    graph: ProjectGraph,
    changed_files: dict[str, set[int]],
    changed_symbols: tuple[str, ...] = (),
) -> ChangeImpact:
    """Identify directly changed symbols and trace transitive reverse-dependency impact."""
    norm_changed: dict[str, set[int]] = {
        k.replace("\\", "/"): set(v) for k, v in changed_files.items()
    }

    direct: set[str] = set()
    for rel_path, lines in sorted(norm_changed.items()):
        file_syms = [s for s in graph.symbols.values() if s.file == rel_path]
        if not lines:
            for s in file_syms:
                direct.add(s.qualname)
            continue

        non_mod = [s for s in file_syms if s.kind != "module"]
        matched_lines: set[int] = set()
        for s in non_mod:
            hits = {ln for ln in lines if s.lineno <= ln <= s.end_lineno}
            if hits:
                direct.add(s.qualname)
                matched_lines.update(hits)
        if lines - matched_lines or not non_mod:
            for s in file_syms:
                if s.kind == "module":
                    direct.add(s.qualname)

    for sym_spec in changed_symbols:
        if sym_spec in graph.symbols:
            direct.add(sym_spec)
        else:
            for qn in graph.symbols:
                if qn.endswith(f":{sym_spec}") or qn.endswith(f".{sym_spec}"):
                    direct.add(qn)

    # Build reverse dependency adjacency: target -> sorted list of dependents.
    rev_adj: dict[str, set[str]] = {}

    def _add_rev(target: str, dependent: str) -> None:
        if target in graph.symbols and dependent in graph.symbols and target != dependent:
            rev_adj.setdefault(target, set()).add(dependent)

    # 1. Reverse call edges.
    for caller, callee, _ in graph.call_edges:
        _add_rev(callee, caller)
        # If callee is Class.__init__, also link Class -> caller.
        if callee.endswith(".__init__"):
            _add_rev(callee[: -len(".__init__")], caller)

    # 2. Reverse class inheritance edges (if base class changes, subclasses are affected).
    for cls_q, bases in graph.class_bases.items():
        for b in bases:
            _add_rev(b, cls_q)

    # 3. If a method changes, check callers of overridden base method or class;
    #    if a class changes, its methods can be impacted too.
    for sym_q, info in graph.symbols.items():
        if info.kind == "method" and ":" in sym_q and "." in sym_q.split(":", 1)[1]:
            cls_q = sym_q.rsplit(".", 1)[0]
            _add_rev(cls_q, sym_q)

    # 4. Reverse import edges.
    for mod_q, imp_targets in graph.imports.items():
        for tgt in imp_targets:
            _add_rev(tgt, mod_q)

    # BFS from directly changed symbols.
    ordered_direct = tuple(sorted(direct))
    visited: set[str] = set(ordered_direct)
    impact_paths: dict[str, list[str]] = {s: [s] for s in ordered_direct}
    queue: deque[str] = deque(ordered_direct)

    while queue:
        cur = queue.popleft()
        cur_path = impact_paths[cur]
        for dep in sorted(rev_adj.get(cur, ())):
            if dep not in visited:
                visited.add(dep)
                impact_paths[dep] = [*cur_path, dep]
                queue.append(dep)

    affected_symbols = tuple(sorted(visited))
    affected_files_set = set(norm_changed.keys())
    for sq in affected_symbols:
        if sq in graph.symbols:
            affected_files_set.add(graph.symbols[sq].file)

    affected_files = tuple(sorted(affected_files_set))
    affected_tests = tuple(f for f in affected_files if is_test_file(f))

    ev_payload = {
        "changed_files": {k: sorted(v) for k, v in sorted(norm_changed.items())},
        "directly_changed_symbols": list(ordered_direct),
        "affected_symbols": list(affected_symbols),
    }
    evidence_id = f"EV-A-{sha256_json(ev_payload)[:12]}"

    return ChangeImpact(
        changed_files=tuple(sorted(norm_changed.keys())),
        directly_changed_symbols=ordered_direct,
        affected_symbols=affected_symbols,
        affected_files=affected_files,
        affected_tests=affected_tests,
        impact_paths=impact_paths,
        evidence_id=evidence_id,
    )
