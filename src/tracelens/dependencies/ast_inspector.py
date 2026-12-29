"""Offline environment query, AST import extraction, and deprecated API inspection."""

from __future__ import annotations

import ast
import importlib.metadata as importlib_metadata
import pathlib

from tracelens.dependencies.models import (
    COLLECTIONS_DEPRECATED_ABCS,
    COMMON_IMPORT_TO_DISTS,
    STDLIB_MODULES,
    DeprecatedApiHit,
    ImportOccurrence,
    normalize_package_name,
)
from tracelens.source.discovery import iter_project_python_files
from tracelens.source.graph import ProjectGraph

_DEPRECATED_TOP_MODULES: dict[str, tuple[str, str, str]] = {
    "imp": ("imp", "high", "Deprecated/removed stdlib module 'imp'"),
    "distutils": ("distutils", "high", "Deprecated/removed module 'distutils'"),
    "cgi": ("cgi", "high", "Deprecated/removed stdlib module 'cgi'"),
    "pkg_resources": ("pkg_resources", "medium", "Deprecated 'pkg_resources'; prefer importlib.metadata"),
}


def query_local_environment() -> tuple[dict[str, str], dict[str, set[str]]]:
    """Query local installed distributions offline via importlib.metadata."""
    installed_versions: dict[str, str] = {}
    import_to_dists: dict[str, set[str]] = {}
    for imp_name, dists in COMMON_IMPORT_TO_DISTS.items():
        norm_set = {normalize_package_name(d) for d in dists}
        import_to_dists.setdefault(imp_name.lower(), set()).update(norm_set)
        import_to_dists.setdefault(normalize_package_name(imp_name), set()).update(norm_set)
    try:
        for dist in importlib_metadata.distributions():
            raw_name = dist.metadata.get("Name") if dist.metadata is not None else None
            if raw_name and dist.version:
                installed_versions.setdefault(normalize_package_name(str(raw_name)), str(dist.version))
    except Exception:
        pass
    try:
        for top_pkg, dist_names in importlib_metadata.packages_distributions().items():
            norm_dists = {normalize_package_name(d) for d in dist_names if d}
            if norm_dists:
                import_to_dists.setdefault(top_pkg.lower(), set()).update(norm_dists)
                import_to_dists.setdefault(normalize_package_name(top_pkg), set()).update(norm_dists)
    except Exception:
        pass
    return installed_versions, import_to_dists


def resolve_import_candidates(imp_top: str, import_to_dists: dict[str, set[str]]) -> set[str]:
    """Return candidate normalized distribution names for an imported top-level module."""
    norm = normalize_package_name(imp_top)
    cands = {norm}
    cands.update(import_to_dists.get(imp_top.lower(), set()))
    cands.update(import_to_dists.get(norm, set()))
    return cands


def _file_to_mod_prefix(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        return norm[: -len("/__init__.py")].replace("/", ".")
    if norm == "__init__.py":
        return "__init__"
    return (norm[:-3] if norm.endswith(".py") else norm).replace("/", ".")


def _iter_shallow_nodes(stmt: ast.stmt) -> list[ast.AST]:
    result: list[ast.AST] = []
    stack: list[ast.AST] = [stmt]
    while stack:
        cur = stack.pop()
        result.append(cur)
        for child in ast.iter_child_nodes(cur):
            if cur is not stmt and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if cur is stmt and isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and child in getattr(stmt, "body", ()):
                continue
            stack.append(child)
    return result


def _collect_graph_external_occurrences(
    graph: ProjectGraph, src_rel: str, internal_tops: set[str],
    seen_occ: set[tuple[str, str, int, str]], occurrences: list[ImportOccurrence],
) -> None:
    for sym_q, sym_info in sorted(graph.symbols.items()):
        norm = sym_info.file.replace("\\", "/").lstrip("./")
        if src_rel != "." and norm != src_rel and not norm.startswith(src_rel + "/"):
            continue
        for ext in (*sym_info.calls, *sym_info.refs):
            if not isinstance(ext, str) or not ext.startswith("external:"):
                continue
            target = ext[len("external:") :]
            top_mod = target.split(".", 1)[0]
            if not top_mod or top_mod in STDLIB_MODULES or top_mod in internal_tops:
                continue
            key = (top_mod, sym_info.file, sym_info.lineno, sym_q)
            if key not in seen_occ:
                seen_occ.add(key)
                occurrences.append(ImportOccurrence(top_mod, target, sym_info.file, sym_info.lineno, sym_q))


def _record_dep(
    seen_dep: set[tuple[str, str, str, int]], hits: list[DeprecatedApiHit],
    pkg: str, api: str, severity: str, summary: str, rel_path: str, ln: int, sym: str,
) -> None:
    if (pkg, api, rel_path, ln) not in seen_dep:
        seen_dep.add((pkg, api, rel_path, ln))
        hits.append(DeprecatedApiHit(pkg, api, severity, summary, rel_path, ln, sym))


def _inspect_import_node(
    node: ast.Import, rel_path: str, ln: int, node_sym: str,
    aliases: dict[str, set[str]], internal_tops: set[str],
    seen_occ: set[tuple[str, str, int, str]], occurrences: list[ImportOccurrence],
    seen_dep: set[tuple[str, str, str, int]], hits: list[DeprecatedApiHit],
) -> None:
    for alias in node.names:
        if alias.name == "*":
            continue
        top = alias.name.split(".", 1)[0]
        bound = alias.asname or top
        if alias.name in ("collections", "asyncio", "yaml"):
            aliases[f"{alias.name}_mod"].add(bound)
        if top in _DEPRECATED_TOP_MODULES:
            pkg, sev, msg = _DEPRECATED_TOP_MODULES[top]
            _record_dep(seen_dep, hits, pkg, pkg, sev, f"{msg} imported in {rel_path}:{ln}.", rel_path, ln, node_sym)
        if top not in STDLIB_MODULES and top not in internal_tops:
            okey = (top, rel_path, ln, node_sym)
            if okey not in seen_occ:
                seen_occ.add(okey)
                occurrences.append(ImportOccurrence(top, alias.name, rel_path, ln, node_sym))


def _inspect_import_from_node(
    node: ast.ImportFrom, rel_path: str, ln: int, node_sym: str,
    aliases: dict[str, set[str]], internal_tops: set[str],
    seen_occ: set[tuple[str, str, int, str]], occurrences: list[ImportOccurrence],
    seen_dep: set[tuple[str, str, str, int]], hits: list[DeprecatedApiHit],
) -> None:
    if node.level > 0 or not node.module:
        return
    top = node.module.split(".", 1)[0]
    if node.module == "collections":
        for a in node.names:
            if a.name in COLLECTIONS_DEPRECATED_ABCS:
                aliases["col_abc"].add(a.asname or a.name)
                _record_dep(seen_dep, hits, "collections", f"collections.{a.name}", "high", f"Deprecated collections.{a.name} imported in {rel_path}:{ln}; use collections.abc.{a.name}.", rel_path, ln, node_sym)
    elif node.module == "asyncio":
        for a in node.names:
            if a.name == "coroutine":
                aliases["asyncio_coro"].add(a.asname or a.name)
                _record_dep(seen_dep, hits, "asyncio", "asyncio.coroutine", "high", f"Deprecated/removed asyncio.coroutine imported in {rel_path}:{ln}; use 'async def'.", rel_path, ln, node_sym)
    elif top in _DEPRECATED_TOP_MODULES:
        pkg, sev, msg = _DEPRECATED_TOP_MODULES[top]
        _record_dep(seen_dep, hits, pkg, node.module, sev, f"{msg} imported in {rel_path}:{ln}.", rel_path, ln, node_sym)
    elif node.module == "yaml":
        for a in node.names:
            if a.name == "load":
                aliases["yaml_load"].add(a.asname or a.name)
    if top not in STDLIB_MODULES and top not in internal_tops:
        okey = (top, rel_path, ln, node_sym)
        if okey not in seen_occ:
            seen_occ.add(okey)
            occurrences.append(ImportOccurrence(top, node.module, rel_path, ln, node_sym))


def _inspect_attr_or_call(
    node: ast.AST, rel_path: str, ln: int, node_sym: str, aliases: dict[str, set[str]],
    seen_dep: set[tuple[str, str, str, int]], hits: list[DeprecatedApiHit],
) -> None:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        if node.value.id in aliases["collections_mod"] and node.attr in COLLECTIONS_DEPRECATED_ABCS:
            _record_dep(seen_dep, hits, "collections", f"collections.{node.attr}", "high", f"Deprecated collections.{node.attr} accessed in {rel_path}:{ln}; use collections.abc.{node.attr}.", rel_path, ln, node_sym)
        elif node.value.id in aliases["asyncio_mod"] and node.attr == "coroutine":
            _record_dep(seen_dep, hits, "asyncio", "asyncio.coroutine", "high", f"Deprecated/removed asyncio.coroutine used in {rel_path}:{ln}; use 'async def'.", rel_path, ln, node_sym)
    elif isinstance(node, ast.Call):
        is_yaml = (
            (isinstance(node.func, ast.Attribute) and node.func.attr == "load" and isinstance(node.func.value, ast.Name) and node.func.value.id in aliases["yaml_mod"])
            or (isinstance(node.func, ast.Name) and node.func.id in aliases["yaml_load"])
        )
        if is_yaml and not any(kw.arg in ("Loader", None) for kw in node.keywords) and len(node.args) < 2:
            _record_dep(seen_dep, hits, "pyyaml", "yaml.load", "high", f"Unsafe/deprecated yaml.load() call without Loader in {rel_path}:{ln}; use yaml.safe_load() or pass Loader=.", rel_path, ln, node_sym)


def _walk_ast_scope(
    stmts: list[ast.stmt], scope_sym: str, mod_prefix: str, rel_path: str, aliases: dict[str, set[str]],
    internal_tops: set[str], seen_occ: set[tuple[str, str, int, str]], occurrences: list[ImportOccurrence],
    seen_dep: set[tuple[str, str, str, int]], hits: list[DeprecatedApiHit],
) -> None:
    for st in stmts:
        is_def = isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        node_sym = (f"{scope_sym}.{st.name}" if ":" in scope_sym else f"{mod_prefix}:{st.name}") if is_def else scope_sym
        for node in _iter_shallow_nodes(st):
            ln = getattr(node, "lineno", 1)
            if isinstance(node, ast.Import):
                _inspect_import_node(node, rel_path, ln, node_sym, aliases, internal_tops, seen_occ, occurrences, seen_dep, hits)
            elif isinstance(node, ast.ImportFrom):
                _inspect_import_from_node(node, rel_path, ln, node_sym, aliases, internal_tops, seen_occ, occurrences, seen_dep, hits)
            elif isinstance(node, (ast.Attribute, ast.Call)):
                _inspect_attr_or_call(node, rel_path, ln, node_sym, aliases, seen_dep, hits)
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in st.decorator_list:
                if isinstance(dec, ast.Name) and dec.id in aliases["asyncio_coro"]:
                    _record_dep(seen_dep, hits, "asyncio", "asyncio.coroutine", "high", f"Deprecated/removed @asyncio.coroutine decorator in {rel_path}:{dec.lineno}; use 'async def'.", rel_path, dec.lineno, node_sym)
            _walk_ast_scope(st.body, node_sym, mod_prefix, rel_path, aliases, internal_tops, seen_occ, occurrences, seen_dep, hits)
        elif isinstance(st, ast.ClassDef):
            _walk_ast_scope(st.body, node_sym, mod_prefix, rel_path, aliases, internal_tops, seen_occ, occurrences, seen_dep, hits)


def inspect_source_ast_and_graph(
    project_real: str, src_rel: str, graph: ProjectGraph, internal_tops: set[str], limitations: list[str],
) -> tuple[list[ImportOccurrence], list[DeprecatedApiHit]]:
    """Inspect external imports (ProjectGraph + AST) and deprecated API usage."""
    occurrences: list[ImportOccurrence] = []
    deprecated_hits: list[DeprecatedApiHit] = []
    seen_occ: set[tuple[str, str, int, str]] = set()
    seen_dep: set[tuple[str, str, str, int]] = set()
    _collect_graph_external_occurrences(graph, src_rel, internal_tops, seen_occ, occurrences)
    _, py_files = iter_project_python_files(project_real)
    for rel_path, full_path in py_files:
        norm = rel_path.replace("\\", "/").lstrip("./")
        if src_rel != "." and norm != src_rel and not norm.startswith(src_rel + "/"):
            continue
        try:
            tree = ast.parse(pathlib.Path(full_path).read_text(encoding="utf-8", errors="replace"), filename=rel_path)
        except (SyntaxError, RecursionError, ValueError) as exc:
            detail = f"{exc.msg} (line {exc.lineno})" if isinstance(exc, SyntaxError) else str(exc)
            limitations.append(f"SyntaxError in {rel_path}: {detail}")
            continue
        except OSError:
            continue
        aliases: dict[str, set[str]] = {k: set() for k in ("collections_mod", "col_abc", "asyncio_mod", "asyncio_coro", "yaml_mod", "yaml_load")}
        _walk_ast_scope(tree.body, _file_to_mod_prefix(rel_path), _file_to_mod_prefix(rel_path), rel_path, aliases, internal_tops, seen_occ, occurrences, seen_dep, deprecated_hits)
    return occurrences, deprecated_hits
