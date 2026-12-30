"""Function-scoped and repository-wide transitive side-effect analysis (Stage 3.1 P2)."""

from __future__ import annotations

import ast
from collections import deque
from dataclasses import dataclass, field

from tracelens.semantic.effect_ast import scan_stmts_effects
from tracelens.semantic.effect_bindings import ModuleBindings, build_module_bindings
from tracelens.semantic.effect_rules import (
    EffectFinding,
    EffectKind,
    FunctionEffectProfile,
    classify_target_call,
    is_pure_stdlib_call,
)
from tracelens.source.graph import ProjectGraph, _file_to_module_name
from tracelens.source.graph_extensions import ExtendedGraphIntel


@dataclass
class RepoEffectIndex:
    """Lazy per-snapshot cache of module bindings and top-level import effects."""

    sources: dict[str, str]
    mod_to_file: dict[str, str] = field(default_factory=dict)
    _bindings: dict[str, ModuleBindings] = field(default_factory=dict)
    _top_effects: dict[str, tuple[EffectFinding, ...]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.mod_to_file:
            for rel in sorted(self.sources):
                norm = rel.replace("\\", "/")
                mod_name, _ = _file_to_module_name(norm)
                if mod_name not in self.mod_to_file or norm.startswith("src/"):
                    self.mod_to_file[mod_name] = norm

    def bindings_for_file(self, rel_path: str) -> ModuleBindings | None:
        norm = rel_path.replace("\\", "/")
        if norm in self._bindings:
            return self._bindings[norm]
        if norm not in self.sources:
            return None
        mod_name, _ = _file_to_module_name(norm)
        mb = build_module_bindings(self.sources[norm], mod_name, norm)
        self._bindings[norm] = mb
        return mb

    def top_effects_for_mod(self, mod_name: str) -> tuple[EffectFinding, ...]:
        if mod_name in self._top_effects:
            return self._top_effects[mod_name]
        rel = self.mod_to_file.get(mod_name, "")
        mb = self.bindings_for_file(rel) if rel else None
        res = _scan_module_top_effects(mb) if mb is not None else ()
        self._top_effects[mod_name] = res
        return res


def _fn_params(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    names = {a.arg for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs)}
    if fn_node.args.vararg:
        names.add(fn_node.args.vararg.arg)
    if fn_node.args.kwarg:
        names.add(fn_node.args.kwarg.arg)
    return names


def _dedup_findings(items: list[EffectFinding]) -> tuple[EffectFinding, ...]:
    seen: set[tuple[EffectKind, str, tuple[str, ...]]] = set()
    out: list[EffectFinding] = []
    for f in items:
        key = (f.kind, f.label, f.call_chain)
        if key not in seen:
            seen.add(key)
            out.append(f)
    out.sort(key=lambda f: (f.kind.value, f.label, f.symbol, f.call_chain, f.lineno))
    return tuple(out)


def _scan_module_top_effects(mb: ModuleBindings) -> tuple[EffectFinding, ...]:
    if mb.tree is None:
        return ()
    mod_root = f"import:{mb.mod_name}"
    top_findings, top_callees = scan_stmts_effects(mb.tree.body, mb, owner_sym=mod_root, local_params=set(), top_mode=True)
    seen: set[str] = set()
    q: deque[tuple[str, tuple[str, ...]]] = deque((c, (mod_root, c)) for c in sorted(top_callees))
    while q:
        cname, chain = q.popleft()
        if cname in seen or cname not in mb.local_fns:
            continue
        seen.add(cname)
        fn = mb.local_fns[cname]
        sub_f, sub_c = scan_stmts_effects(fn.body, mb, owner_sym=cname, local_params=_fn_params(fn), top_mode=False)
        for sf in sub_f:
            kind = EffectKind.IMPORT_EFFECT if sf.kind == EffectKind.EXTERNAL_IO else sf.kind
            top_findings.append(EffectFinding(kind, sf.label, sf.symbol, chain, sf.lineno))
        for nc in sorted(sub_c):
            if nc not in seen:
                q.append((nc, (*chain, nc)))
    return tuple(top_findings)


def analyze_callable_effects(src: str, func_name: str) -> FunctionEffectProfile:
    """Analyze a single function and its reachable helpers without sibling contamination."""
    mb = build_module_bindings(src, "<snippet>")
    if mb.parse_failed or mb.tree is None:
        return FunctionEffectProfile(func_name, (EffectFinding(EffectKind.DYNAMIC_CODE, "syntax_unparseable", func_name, (func_name,), 0),))
    findings: list[EffectFinding] = list(_scan_module_top_effects(mb))
    seen: set[str] = set()
    q: deque[tuple[str, tuple[str, ...]]] = deque([(func_name, (func_name,))])
    while q:
        cur, chain = q.popleft()
        if cur in seen:
            continue
        if ":" in cur:
            _check_external_target(cur.replace(":", "."), cur, chain, findings)
            continue
        if cur not in mb.local_fns:
            continue
        seen.add(cur)
        fn = mb.local_fns[cur]
        local_f, callees = scan_stmts_effects(fn.body, mb, owner_sym=cur, local_params=_fn_params(fn), top_mode=False)
        for dec in fn.decorator_list:
            dname = dec.func.id if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) else (dec.id if isinstance(dec, ast.Name) else None)
            if dname and dname in mb.local_fns:
                callees.add(dname)
        for lf in local_f:
            findings.append(EffectFinding(lf.kind, lf.label, lf.symbol, chain, lf.lineno))
        for nxt in sorted(callees):
            if nxt not in seen:
                q.append((nxt, (*chain, nxt)))
    return FunctionEffectProfile(target_symbol=func_name, findings=_dedup_findings(findings))


def _forward_adj(graph: ProjectGraph | None, ext_intel: ExtendedGraphIntel | None) -> dict[str, list[str]]:
    adj: dict[str, list[str]] = {}
    if graph is None:
        return adj
    for caller, callee, kind in graph.call_edges:
        if kind != "builtin":
            adj.setdefault(caller, []).append(callee)
    if ext_intel is not None:
        for fn, dec in ext_intel.decorator_edges:
            adj.setdefault(fn, []).append(dec)
        for owner, cb, _ in ext_intel.callback_edges:
            adj.setdefault(owner, []).append(cb)
    return adj


def _collect_import_effects(
    target_sym: str, start_mod: str, index: RepoEffectIndex, graph: ProjectGraph | None,
) -> list[EffectFinding]:
    visited: set[str] = set()
    q: deque[str] = deque([start_mod])
    out: list[EffectFinding] = []
    while q:
        mod = q.popleft()
        if mod in visited:
            continue
        visited.add(mod)
        for tf in index.top_effects_for_mod(mod):
            chain = (target_sym, *tf.call_chain) if mod != start_mod else (target_sym, tf.label)
            out.append(EffectFinding(tf.kind, tf.label, tf.symbol, chain, tf.lineno))
        if graph is None:
            continue
        for imp in graph.imports.get(mod, ()):
            imp_mod = imp.split(":", 1)[0]
            if imp_mod not in visited and imp_mod in index.mod_to_file:
                q.append(imp_mod)
    return out


def _check_external_target(ext_tgt: str, owner: str, chain: tuple[str, ...], findings: list[EffectFinding]) -> None:
    if hit := classify_target_call(ext_tgt):
        findings.append(EffectFinding(hit[0], hit[1], owner, chain, 0))
    elif not is_pure_stdlib_call(ext_tgt):
        findings.append(EffectFinding(EffectKind.UNRESOLVED_DYNAMIC, f"unresolved_external:{ext_tgt}", owner, chain, 0))


def _inspect_repo_node(
    cur: str, chain: tuple[str, ...], idx: RepoEffectIndex, graph: ProjectGraph | None,
    dyn_by_sym: dict[str, list[dict[str, str]]], findings: list[EffectFinding],
) -> set[str]:
    if cur.startswith("external:"):
        _check_external_target(cur[len("external:") :], cur, chain, findings)
        return set()
    for db in dyn_by_sym.get(cur, ()):
        reason = db.get("reason", "dynamic_dispatch")
        kind = EffectKind.DYNAMIC_CODE if reason in ("dynamic_getattr", "dynamic_setattr", "dynamic___import__", "dynamic_importlib") else EffectKind.UNRESOLVED_DYNAMIC
        findings.append(EffectFinding(kind, reason, cur, chain, int(db.get("lineno", "0") or 0)))
    cmod, _, cshort = cur.partition(":")
    cfile = graph.symbols[cur].file.replace("\\", "/") if (graph and cur in graph.symbols) else idx.mod_to_file.get(cmod, "")
    mb = idx.bindings_for_file(cfile) if cfile else None
    if mb is None:
        if cmod and cmod != "<snippet>" and (graph is None or cur not in graph.symbols):
            _check_external_target(f"{cmod}.{cshort}" if cshort else cmod, cur, chain, findings)
        return set()
    if not (cshort and cshort in mb.local_fns):
        return set()
    fn = mb.local_fns[cshort]
    local_f, loc_callees = scan_stmts_effects(fn.body, mb, owner_sym=cur, local_params=_fn_params(fn), top_mode=False)
    for lf in local_f:
        findings.append(EffectFinding(lf.kind, lf.label, cur, chain, lf.lineno))
    return {lc if (":" in lc or lc.startswith("external:")) else f"{cmod}:{lc}" for lc in sorted(loc_callees)}


def analyze_repo_symbol_effects(
    target_sym: str, sources: dict[str, str], graph: ProjectGraph | None = None,
    ext_intel: ExtendedGraphIntel | None = None, *, index: RepoEffectIndex | None = None,
) -> FunctionEffectProfile:
    """Trace direct + transitive helper, decorator, callback, import, and dynamic effects for `target_sym`."""
    idx = index or RepoEffectIndex(sources)
    adj = _forward_adj(graph, ext_intel)
    start_mod = target_sym.split(":", 1)[0] if ":" in target_sym else target_sym
    findings: list[EffectFinding] = _collect_import_effects(target_sym, start_mod, idx, graph)
    dyn_by_sym: dict[str, list[dict[str, str]]] = {}
    for db in (ext_intel.dynamic_boundaries if ext_intel else ()):
        dyn_by_sym.setdefault(db.get("symbol", ""), []).append(db)
    visited: set[str] = set()
    q: deque[tuple[str, tuple[str, ...]]] = deque([(target_sym, (target_sym,))])
    while q:
        cur, chain = q.popleft()
        if cur in visited or cur == "unresolved":
            continue
        visited.add(cur)
        nxt_nodes = _inspect_repo_node(cur, chain, idx, graph, dyn_by_sym, findings) | set(adj.get(cur, ()))
        for nxt in sorted(nxt_nodes):
            if nxt not in visited:
                q.append((nxt, (*chain, nxt)))
    return FunctionEffectProfile(target_symbol=target_sym, findings=_dedup_findings(findings))


def merge_effect_profiles(*profiles: FunctionEffectProfile) -> FunctionEffectProfile:
    """Combine old/new FunctionEffectProfiles while deduplicating findings."""
    target = next((p.target_symbol for p in profiles if p.target_symbol), "")
    return FunctionEffectProfile(target_symbol=target, findings=_dedup_findings([f for p in profiles for f in p.findings]))


def analyze_caller_effects_pair(
    caller_sym: str, old_tree: dict[str, str], new_tree: dict[str, str],
    graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    old_idx: RepoEffectIndex, new_idx: RepoEffectIndex,
    *, old_graph: ProjectGraph | None = None, old_ext_intel: ExtendedGraphIntel | None = None,
    old_caller_sym: str | None = None,
) -> FunctionEffectProfile:
    """Analyze both old and new revision snapshots independently using each snapshot's own graph."""
    o_sym = old_caller_sym or caller_sym
    p_new = analyze_repo_symbol_effects(caller_sym, new_tree, graph=graph, ext_intel=ext_intel, index=new_idx)
    if old_graph is not None:
        eff_og, eff_oext = old_graph, old_ext_intel
    elif old_tree == new_tree:
        eff_og, eff_oext = graph, ext_intel
    else:
        from tracelens.source.graph import build_project_graph
        from tracelens.source.graph_extensions import build_extended_graph_intel
        eff_og = build_project_graph(".", files=old_tree)
        eff_oext = build_extended_graph_intel(".", eff_og, files=old_tree)
    p_old = analyze_repo_symbol_effects(o_sym, old_tree, graph=eff_og, ext_intel=eff_oext, index=old_idx)
    return merge_effect_profiles(p_new, p_old)
