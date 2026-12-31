"""Prioritized reverse call-graph BFS for Stage 3 causal propagation."""

from __future__ import annotations

from collections import deque

from tracelens.source.git_scope import is_test_file
from tracelens.source.graph import ProjectGraph
from tracelens.source.graph_extensions import ExtendedGraphIntel

_API_CONF_RANK: dict[str, int] = {"high": 3, "medium": 2, "low": 1, "none": 0}


def _build_reverse_edges(graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None) -> dict[str, list[tuple[str, str]]]:
    rev_edges: dict[str, list[tuple[str, str]]] = {}
    for caller, callee, kind in graph.call_edges:
        if caller in graph.symbols and callee in graph.symbols and caller != callee:
            rev_edges.setdefault(callee, []).append((caller, f"call:{kind}"))
    if ext_intel is not None:
        for dec_fn, decorator in ext_intel.decorator_edges:
            rev_edges.setdefault(decorator, []).append((dec_fn, "decorator"))
        for owner, cb, cb_kind in ext_intel.callback_edges:
            rev_edges.setdefault(cb, []).append((owner, cb_kind))
    return rev_edges


def _static_import_refs(root_sym: str, graph: ProjectGraph, caller_files: set[str]) -> list[tuple[str, tuple[str, ...], str]]:
    root_file = graph.symbols[root_sym].file if root_sym in graph.symbols else ""
    root_mod = next((q for q, s in graph.symbols.items() if s.kind == "module" and s.file == root_file), None)
    refs: list[tuple[str, tuple[str, ...], str]] = []
    for mod_q, imps in sorted(graph.imports.items()):
        m_info = graph.symbols.get(mod_q)
        if m_info is None or is_test_file(m_info.file) or m_info.file in caller_files:
            continue
        if root_sym in imps or (root_mod and root_mod in imps):
            refs.append((mod_q, (root_sym, mod_q), "static_import_ref"))
    return refs


def collect_reverse_paths_with_meta(
    root_sym: str, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None, max_hops: int = 4,
) -> tuple[list[tuple[str, tuple[str, ...], str]], bool]:
    """Return `(paths, hop_capped)` via cycle-safe reverse BFS."""
    rev_edges = _build_reverse_edges(graph, ext_intel)
    seen: set[str] = {root_sym}
    q: deque[tuple[str, tuple[str, ...]]] = deque([(root_sym, (root_sym,))])
    out: list[tuple[str, tuple[str, ...], str]] = []
    hop_capped = False
    while q:
        cur, path = q.popleft()
        if len(path) - 1 >= max_hops:
            if rev_edges.get(cur):
                hop_capped = True
            continue
        for nxt, hint in sorted(rev_edges.get(cur, ())):
            if nxt in seen or is_test_file(graph.symbols[nxt].file):
                continue
            seen.add(nxt)
            new_path = (*path, nxt)
            if graph.symbols[nxt].kind in ("function", "method", "module"):
                out.append((nxt, new_path, hint))
            q.append((nxt, new_path))
    api_sigs = (ext_intel.public_api_signals or {}) if ext_intel else {}
    out.sort(key=lambda item: (len(item[1]) - 1, -_API_CONF_RANK.get(api_sigs[item[0]].confidence if item[0] in api_sigs else "none", 0), item[0]))
    caller_files = {graph.symbols[s].file for s in seen if s in graph.symbols}
    return [*out, *_static_import_refs(root_sym, graph, caller_files)], hop_capped


def collect_reverse_paths(
    root_sym: str, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None, max_hops: int = 4,
) -> list[tuple[str, tuple[str, ...], str]]:
    """Return prioritized [(caller_sym, (root -> ... -> caller), rel_hint)] via cycle-safe reverse BFS."""
    paths, _ = collect_reverse_paths_with_meta(root_sym, graph, ext_intel, max_hops=max_hops)
    return paths
