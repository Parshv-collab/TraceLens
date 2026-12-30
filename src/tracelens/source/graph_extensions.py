"""Stage 3 dependency graph extensions: decorators, callbacks, cycles, public APIs, and dynamic boundaries."""

from __future__ import annotations

import ast
import pathlib
from dataclasses import dataclass
from typing import Any

from tracelens.source.discovery import iter_project_python_files
from tracelens.source.git_scope import is_test_file
from tracelens.source.graph import ProjectGraph, _file_to_module_name

_ENTRYPOINT_DECORATORS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "route", "api_route", "command", "group", "callback", "task"}
)


@dataclass(frozen=True)
class PublicApiSignal:
    """Evidence-backed classification of whether a symbol is externally reachable."""

    symbol: str
    confidence: str  # high | medium | low | none
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {"symbol": self.symbol, "confidence": self.confidence, "evidence": list(self.evidence)}


@dataclass(frozen=True)
class ExtendedGraphIntel:
    """Supplemental dependency intelligence layered atop ProjectGraph."""

    decorator_edges: tuple[tuple[str, str], ...] = ()
    callback_edges: tuple[tuple[str, str, str], ...] = ()
    call_cycles: tuple[tuple[str, ...], ...] = ()
    public_api_signals: dict[str, PublicApiSignal] = None  # type: ignore[assignment]
    dynamic_boundaries: tuple[dict[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "decorator_edges": [list(e) for e in self.decorator_edges],
            "callback_edges": [list(e) for e in self.callback_edges],
            "call_cycles": [list(c) for c in self.call_cycles],
            "public_api_signals": {k: v.to_dict() for k, v in sorted((self.public_api_signals or {}).items())},
            "dynamic_boundaries": list(self.dynamic_boundaries),
        }


def _load_sources(project_dir: str, files: dict[str, str] | None) -> dict[str, str]:
    if files is not None:
        return {k.replace("\\", "/"): v for k, v in sorted(files.items())}
    _, py_files = iter_project_python_files(project_dir)
    return {rel: pathlib.Path(full).read_text(encoding="utf-8", errors="replace") for rel, full in py_files}


def _build_short_name_map(graph: ProjectGraph) -> dict[str, list[str]]:
    by_short: dict[str, list[str]] = {}
    for qn, info in graph.symbols.items():
        if info.kind in ("function", "method", "class") and ":" in qn:
            short = qn.split(":", 1)[1].rsplit(".", 1)[-1]
            by_short.setdefault(short, []).append(qn)
    return by_short


def _resolve_target_in_mod(
    expr: ast.AST, mod_name: str, graph: ProjectGraph, by_short: dict[str, list[str]],
) -> str | None:
    if isinstance(expr, ast.Name):
        local_q = f"{mod_name}:{expr.id}"
        if local_q in graph.symbols:
            return local_q
        for imp in graph.imports.get(mod_name, ()):
            if imp.endswith(f":{expr.id}") or imp.endswith(f".{expr.id}"):
                if imp in graph.symbols:
                    return imp
        cands = by_short.get(expr.id, ())
        return cands[0] if len(cands) == 1 else None
    if isinstance(expr, ast.Call):
        return _resolve_target_in_mod(expr.func, mod_name, graph, by_short)
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        for imp in graph.imports.get(mod_name, ()):
            if imp.endswith(f".{expr.value.id}") or imp == expr.value.id:
                cand = f"{imp}:{expr.attr}"
                if cand in graph.symbols:
                    return cand
    return None


def _decorator_label(dec: ast.AST) -> str | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _scan_module_exports(
    tree: ast.Module, mod_name: str, is_pkg: bool, api_sigs: dict[str, list[tuple[str, str]]], reexport_names: set[str],
) -> set[str]:
    if is_pkg:
        for st in tree.body:
            if isinstance(st, ast.ImportFrom):
                reexport_names.update(a.name for a in st.names if a.name != "*")
    all_exports: set[str] = set()
    for st in tree.body:
        if isinstance(st, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "__all__" for t in st.targets):
            if isinstance(st.value, (ast.List, ast.Tuple, ast.Set)):
                all_exports.update(e.value for e in st.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str))
        if isinstance(st, ast.If) and "__main__" in ast.unparse(st.test):
            api_sigs.setdefault(mod_name, []).append(("high", "if __name__ == '__main__' entrypoint"))
    return all_exports


def _visit_fn_signals(
    node: ast.FunctionDef | ast.AsyncFunctionDef, qn: str, mod_name: str, rel_path: str,
    graph: ProjectGraph, by_short: dict[str, list[str]], all_exports: set[str], reexport_names: set[str],
    dec_edges: set[tuple[str, str]], cb_edges: set[tuple[str, str, str]],
    dyn_bounds: list[dict[str, str]], api_sigs: dict[str, list[tuple[str, str]]],
) -> None:
    if node.name in all_exports:
        api_sigs.setdefault(qn, []).append(("high", "Listed in module __all__"))
    if node.name in reexport_names:
        api_sigs.setdefault(qn, []).append(("medium", "Re-exported via package __init__.py"))
    for dec in node.decorator_list:
        if (dlbl := _decorator_label(dec)) and dlbl in _ENTRYPOINT_DECORATORS:
            api_sigs.setdefault(qn, []).append(("high", f"Decorated with @{dlbl}"))
        if tgt := _resolve_target_in_mod(dec, mod_name, graph, by_short):
            dec_edges.add((qn, tgt))
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            _inspect_call_node(sub, qn, mod_name, rel_path, graph, by_short, cb_edges, dyn_bounds)
        elif isinstance(sub, ast.Return) and isinstance(sub.value, ast.Name):
            if tgt := _resolve_target_in_mod(sub.value, mod_name, graph, by_short):
                cb_edges.add((qn, tgt, "returned_callable"))
        elif isinstance(sub, ast.Dict):
            for val in sub.values:
                if isinstance(val, (ast.Name, ast.Attribute)) and (tgt := _resolve_target_in_mod(val, mod_name, graph, by_short)):
                    cb_edges.add((qn, tgt, "dispatch_table"))


def _collect_ast_file_signals(
    rel_path: str, src: str, graph: ProjectGraph, by_short: dict[str, list[str]],
    dec_edges: set[tuple[str, str]], cb_edges: set[tuple[str, str, str]],
    dyn_bounds: list[dict[str, str]], api_sigs: dict[str, list[tuple[str, str]]],
    reexport_names: set[str],
) -> None:
    mod_name, is_pkg = _file_to_module_name(rel_path)
    try:
        tree = ast.parse(src, rel_path)
    except (SyntaxError, ValueError):
        return
    all_exports = _scan_module_exports(tree, mod_name, is_pkg, api_sigs, reexport_names)
    for st in tree.body:
        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn_signals(st, f"{mod_name}:{st.name}", mod_name, rel_path, graph, by_short, all_exports, reexport_names, dec_edges, cb_edges, dyn_bounds, api_sigs)
        elif isinstance(st, ast.ClassDef):
            for m in st.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_fn_signals(m, f"{mod_name}:{st.name}.{m.name}", mod_name, rel_path, graph, by_short, all_exports, reexport_names, dec_edges, cb_edges, dyn_bounds, api_sigs)


def _inspect_call_node(
    node: ast.Call, qn: str, mod_name: str, rel_path: str, graph: ProjectGraph,
    by_short: dict[str, list[str]], cb_edges: set[tuple[str, str, str]], dyn_bounds: list[dict[str, str]],
) -> None:
    for arg in [*node.args, *(kw.value for kw in node.keywords)]:
        if isinstance(arg, (ast.Name, ast.Attribute)):
            tgt = _resolve_target_in_mod(arg, mod_name, graph, by_short)
            if tgt and tgt != qn and graph.symbols.get(tgt) and graph.symbols[tgt].kind in ("function", "method"):
                cb_edges.add((qn, tgt, "callback_arg"))
    if isinstance(node.func, ast.Name) and node.func.id in ("getattr", "setattr", "__import__"):
        dyn_bounds.append({"symbol": qn, "file": rel_path, "lineno": str(node.lineno), "reason": f"dynamic_{node.func.id}"})
    elif isinstance(node.func, ast.Subscript):
        dyn_bounds.append({"symbol": qn, "file": rel_path, "lineno": str(node.lineno), "reason": "subscript_dispatch"})
    elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == "importlib":
        dyn_bounds.append({"symbol": qn, "file": rel_path, "lineno": str(node.lineno), "reason": "dynamic_importlib"})


def _find_call_cycles(graph: ProjectGraph) -> tuple[tuple[str, ...], ...]:
    adj: dict[str, list[str]] = {}
    self_loops = {src for src, dst, _ in graph.call_edges if src == dst and src in graph.symbols}
    for src, dst, _ in graph.call_edges:
        if src != dst and dst in graph.symbols and src in graph.symbols:
            adj.setdefault(src, []).append(dst)
    state: dict[str, Any] = {"idx": 0, "stack": [], "on": set(), "ind": {}, "low": {}, "sccs": []}

    def _strong(v: str) -> None:
        state["ind"][v] = state["low"][v] = state["idx"]
        state["idx"] += 1
        state["stack"].append(v)
        state["on"].add(v)
        for w in adj.get(v, ()):
            if w not in state["ind"]:
                _strong(w)
                state["low"][v] = min(state["low"][v], state["low"][w])
            elif w in state["on"]:
                state["low"][v] = min(state["low"][v], state["ind"][w])
        if state["low"][v] == state["ind"][v]:
            comp: list[str] = []
            while True:
                w = state["stack"].pop()
                state["on"].remove(w)
                comp.append(w)
                if w == v:
                    break
            if len(comp) > 1:
                state["sccs"].append(tuple(sorted(comp)))

    for node in sorted(graph.symbols):
        if node not in state["ind"]:
            _strong(node)
    state["sccs"].extend((sl,) for sl in sorted(self_loops))
    return tuple(sorted(set(state["sccs"])))


def build_extended_graph_intel(
    project_dir: str, graph: ProjectGraph, files: dict[str, str] | None = None,
) -> ExtendedGraphIntel:
    """Compute decorator, callback, cycle, public-API evidence, and dynamic-boundary intel."""
    sources = _load_sources(project_dir, files)
    by_short = _build_short_name_map(graph)
    dec_edges: set[tuple[str, str]] = set()
    cb_edges: set[tuple[str, str, str]] = set()
    dyn_bounds: list[dict[str, str]] = []
    api_raw: dict[str, list[tuple[str, str]]] = {}
    reexports: set[str] = set()

    for rel_path, src in sorted(sources.items()):
        if not is_test_file(rel_path):
            _collect_ast_file_signals(rel_path, src, graph, by_short, dec_edges, cb_edges, dyn_bounds, api_raw, reexports)

    rank = {"high": 3, "medium": 2, "low": 1, "none": 0}
    api_signals: dict[str, PublicApiSignal] = {}
    for qn, info in graph.symbols.items():
        if info.kind in ("function", "method", "module") and not is_test_file(info.file):
            ev_pairs = api_raw.get(qn, [])
            if not ev_pairs and ":" in qn and not qn.split(":", 1)[1].startswith("_"):
                ev_pairs = [("low", "Non-underscore module symbol without explicit export decorator/__all__")]
            if ev_pairs:
                best = max((c for c, _ in ev_pairs), key=lambda c: rank.get(c, 0))
                api_signals[qn] = PublicApiSignal(symbol=qn, confidence=best, evidence=tuple(dict.fromkeys(e for _, e in ev_pairs)))

    return ExtendedGraphIntel(
        decorator_edges=tuple(sorted(dec_edges)),
        callback_edges=tuple(sorted(cb_edges)),
        call_cycles=_find_call_cycles(graph),
        public_api_signals=api_signals,
        dynamic_boundaries=tuple(dyn_bounds),
    )
