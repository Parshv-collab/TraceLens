"""Causal caller propagation engine with batched fail-closed OsSandbox execution (Stage 3.1)."""

from __future__ import annotations

import ast
import json
import tempfile
from collections import deque
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from tracelens.contracts import (
    CallerImpactRecord,
    CallerRelationshipKind,
    InputOrigin,
    PropagationEpistemic,
    PropagationReport,
    SemanticVerdict,
)
from tracelens.correlation.graph_utils import _norm_file
from tracelens.impact.propagation_ast import CallSiteAnalysis, analyze_call_site
from tracelens.impact.propagation_compare import build_sandbox_outcome_record
from tracelens.impact.propagation_sandbox import (
    CallerBatchJob,
    execute_caller_batch_in_sandbox,
    write_snapshot_tree,
)
from tracelens.path_guards import is_git_repo
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.effect_guard import detect_external_side_effect_sinks
from tracelens.source.git_scope import is_test_file
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.graph import ProjectGraph
from tracelens.source.graph_extensions import ExtendedGraphIntel


def _callee_param_tuple(src: str, callee_short: str) -> tuple[str, ...]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == callee_short:
            return tuple(a.arg for a in (*n.args.posonlyargs, *n.args.args) if a.arg not in ("self", "cls"))
    return ()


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


def _collect_reverse_paths(
    root_sym: str, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None, max_hops: int = 4,
) -> list[tuple[str, tuple[str, ...], str]]:
    """Return [(caller_sym, (root -> ... -> caller), rel_hint)] via cycle-safe reverse BFS."""
    rev_edges = _build_reverse_edges(graph, ext_intel)
    seen: set[str] = {root_sym}
    q: deque[tuple[str, tuple[str, ...]]] = deque([(root_sym, (root_sym,))])
    out: list[tuple[str, tuple[str, ...], str]] = []
    while q:
        cur, path = q.popleft()
        if len(path) - 1 >= max_hops:
            continue
        for nxt, hint in sorted(rev_edges.get(cur, ())):
            if nxt in seen or is_test_file(graph.symbols[nxt].file):
                continue
            seen.add(nxt)
            new_path = (*path, nxt)
            if graph.symbols[nxt].kind in ("function", "method", "module"):
                out.append((nxt, new_path, hint))
            q.append((nxt, new_path))
    caller_files = {graph.symbols[s].file for s in seen if s in graph.symbols}
    return [*out, *_static_import_refs(root_sym, graph, caller_files)]


def _blocked_rec(
    base_args: dict[str, Any], cs: CallSiteAnalysis | None, epi: PropagationEpistemic, *,
    rel: CallerRelationshipKind = CallerRelationshipKind.POSSIBLE_INVOCATION,
    origin: InputOrigin | None = None, scope: str | None = None, unc: str = "",
) -> CallerImpactRecord:
    return CallerImpactRecord(
        **base_args, relationship=rel, propagation_status=epi, unaffected_scope=scope,
        arg_mapping_summary=cs.arg_mapping_summary if cs else "", inversion_status=cs.inversion_status if cs else "not_attempted",
        input_origin=origin, uncertainty=unc,
    )


def _static_or_blocked_record(
    base_args: dict[str, Any], cs: CallSiteAnalysis, sandbox: OsSandbox,
    old_tree: dict[str, str], new_tree: dict[str, str], caller_file: str,
    active_witness: dict[str, Any] | None, *, allow_sandbox_exec: bool,
) -> CallerImpactRecord | None:
    if cs.constant_mismatch and not cs.caught_in_try:
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.INFERRED,
            scope=f"constant_call_args_unreachable_for_witness:{json.dumps(active_witness)} (static check only; other paths untested)",
        )
    sinks = (*detect_external_side_effect_sinks(new_tree.get(caller_file, "")), *detect_external_side_effect_sinks(old_tree.get(caller_file, "")))
    if sinks:
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.UNSUPPORTED,
            origin=InputOrigin.UNEXECUTABLE, unc=f"External side-effect sink detected ({sinks[0]}); caller execution skipped.",
        )
    if cs.caller_input is None:
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.INFERRED,
            unc="Conservative witness inversion declined (ambiguous mapping or missing chain witness).",
        )
    if not allow_sandbox_exec:
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE,
            unc="Target execution disabled by ExecutionPolicy (requires allow_execution=True and allow_sandboxed_propagation=True).",
        )
    if not sandbox.is_available():
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE,
            unc="OS-level sandbox unavailable; caller comparison disabled.",
        )
    return None


def _load_repo_revisions(
    repo_root: str, base_rev: str | None, head_rev: str | None, *, is_git: bool | None = None,
) -> tuple[dict[str, str], dict[str, str]]:
    git_flag = is_git_repo(repo_root) if is_git is None else is_git
    return load_revision_trees(repo_root, base_rev, head_rev, is_git=git_flag)


def _prepare_wave_slot(
    *, root_idx: int, slot_idx: int, caller_sym: str, path: tuple[str, ...], edge_hint: str,
    root_short: str, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    old_tree: dict[str, str], new_tree: dict[str, str], chain_w: dict[str, dict[str, Any]],
    witness_origin: InputOrigin | None, sandbox: OsSandbox, allow_sandbox_exec: bool,
) -> tuple[CallerImpactRecord | None, CallerBatchJob | None, dict[str, Any] | None]:
    c_info = graph.symbols[caller_sym]
    caller_short = caller_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in caller_sym else caller_sym
    api_sig = (ext_intel.public_api_signals or {}).get(caller_sym) if ext_intel else None
    base_args = dict(
        caller_symbol=caller_sym, caller_file=c_info.file, caller_lineno=c_info.lineno, hop_distance=len(path) - 1,
        call_path=path, public_api_evidence=api_sig.evidence if api_sig else (), public_api_confidence=api_sig.confidence if api_sig else "none",
    )
    if c_info.kind == "module" or edge_hint == "static_import_ref":
        return _blocked_rec(base_args, None, PropagationEpistemic.INFERRED, rel=CallerRelationshipKind.STATIC_REFERENCE, unc="Import/module reference only; call site not statically resolved."), None, None
    callee_sym = path[-2] if len(path) >= 2 else path[0]
    callee_short = callee_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in callee_sym else callee_sym
    callee_params = _callee_param_tuple(new_tree.get(graph.symbols[callee_sym].file, ""), callee_short) if callee_sym in graph.symbols else ()
    active_w = chain_w.get(callee_sym)
    cs = analyze_call_site(new_tree.get(c_info.file, ""), caller_short, callee_short, callee_params, active_w)
    blocked = _static_or_blocked_record(base_args, cs, sandbox, old_tree, new_tree, c_info.file, active_w, allow_sandbox_exec=allow_sandbox_exec)
    if blocked is not None:
        return blocked, None, None
    assert cs.caller_input is not None
    jid = f"r{root_idx}_s{slot_idx}"
    job = CallerBatchJob(jid, c_info.file, caller_short, (callee_short, root_short), cs.caller_input)
    meta = {"root_idx": root_idx, "slot_idx": slot_idx, "caller_sym": caller_sym, "base_args": base_args, "cs": cs, "origin": witness_origin}
    return None, job, meta


def _collect_root_plans(
    graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    semantic_verdicts: list[SemanticVerdict] | tuple[SemanticVerdict, ...],
    semantic_metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...],
) -> list[dict[str, Any]]:
    plans, seen_roots = [], set()
    for idx, sv in enumerate(semantic_verdicts):
        meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
        vfile = _norm_file(str(meta.get("file") or "")) or str(meta.get("file") or "")
        vsym_raw = str(meta.get("symbol") or "")
        root_q = next(
            (qn for qn, inf in graph.symbols.items() if (_norm_file(inf.file) or inf.file) == vfile and (qn == vsym_raw or qn.endswith(f":{vsym_raw}") or qn.endswith(f".{vsym_raw}"))),
            None,
        )
        if not root_q or root_q in seen_roots:
            continue
        seen_roots.add(root_q)
        paths = _collect_reverse_paths(root_q, graph, ext_intel)[:16]
        chain_w = {root_q: dict(sv.verified_witness)} if isinstance(sv.verified_witness, dict) else {}
        plans.append({"root_q": root_q, "sv": sv, "paths": paths, "chain_w": chain_w, "records": [None] * len(paths)})
    return plans


def _collect_wave_jobs(
    hop: int, plans: list[dict[str, Any]], *, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    old_tree: dict[str, str], new_tree: dict[str, str], sandbox: OsSandbox, allow_sandbox_exec: bool,
) -> tuple[list[CallerBatchJob], dict[str, dict[str, Any]]]:
    jobs: list[CallerBatchJob] = []
    job_metas: dict[str, dict[str, Any]] = {}
    for r_idx, pl in enumerate(plans):
        root_short = pl["root_q"].split(":", 1)[1].rsplit(".", 1)[-1] if ":" in pl["root_q"] else pl["root_q"]
        for s_idx, (csym, cpath, ehint) in enumerate(pl["paths"]):
            if (len(cpath) - 1) != hop:
                continue
            rec, job, jmeta = _prepare_wave_slot(
                root_idx=r_idx, slot_idx=s_idx, caller_sym=csym, path=cpath, edge_hint=ehint,
                root_short=root_short, graph=graph, ext_intel=ext_intel, old_tree=old_tree,
                new_tree=new_tree, chain_w=pl["chain_w"], witness_origin=pl["sv"].input_origin,
                sandbox=sandbox, allow_sandbox_exec=allow_sandbox_exec,
            )
            if rec is not None:
                pl["records"][s_idx] = rec
            elif job is not None and jmeta is not None:
                jobs.append(job)
                job_metas[job.job_id] = jmeta
    return jobs, job_metas


def _execute_wave(
    hop: int, plans: list[dict[str, Any]], *, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    old_tree: dict[str, str], new_tree: dict[str, str], sandbox: OsSandbox, allow_sandbox_exec: bool,
    limits: Any, snap_state: dict[str, Path | None], stack: ExitStack,
) -> None:
    jobs, job_metas = _collect_wave_jobs(
        hop, plans, graph=graph, ext_intel=ext_intel, old_tree=old_tree,
        new_tree=new_tree, sandbox=sandbox, allow_sandbox_exec=allow_sandbox_exec,
    )
    if not jobs:
        return
    if snap_state["path"] is None:
        td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tracelens_prop_"))
        snap_state["path"] = write_snapshot_tree(td, old_tree, new_tree)
    summary = execute_caller_batch_in_sandbox(sandbox, snap_state["path"], jobs, limits=limits)
    for jid, jmeta in job_metas.items():
        cs: CallSiteAnalysis = jmeta["cs"]
        assert cs.caller_input is not None
        rec = build_sandbox_outcome_record(
            jmeta["base_args"], arg_mapping_summary=cs.arg_mapping_summary, inversion_status=cs.inversion_status,
            caller_input=cs.caller_input, witness_origin=jmeta["origin"], payload=summary.results.get(jid),
        )
        pl = plans[jmeta["root_idx"]]
        pl["records"][jmeta["slot_idx"]] = rec
        if rec.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE and rec.tested_caller_input is not None:
            pl["chain_w"][jmeta["caller_sym"]] = rec.tested_caller_input


def propagate_behavioural_impact(
    repo_root: str, *, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    semantic_verdicts: list[SemanticVerdict] | tuple[SemanticVerdict, ...],
    semantic_metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    base_rev: str | None = None, head_rev: str | None = None,
    old_files: dict[str, str] | None = None, new_files: dict[str, str] | None = None,
    sandbox: OsSandbox | None = None, policy: ExecutionPolicy | None = None,
) -> tuple[PropagationReport, ...]:
    """Trace and sandbox-verify how each changed function's behaviour propagates across hop waves."""
    eff_policy = policy or ExecutionPolicy()
    allow_sandbox_exec = bool(eff_policy.allow_execution and eff_policy.allow_sandboxed_propagation)
    sb = sandbox or OsSandbox()
    old_tree, new_tree = (
        ({k.replace("\\", "/"): v for k, v in old_files.items()}, {k.replace("\\", "/"): v for k, v in new_files.items()})
        if (old_files is not None and new_files is not None)
        else _load_repo_revisions(repo_root, base_rev, head_rev)
    )
    plans = _collect_root_plans(graph, ext_intel, semantic_verdicts, semantic_metadata)
    max_hop = max((len(p) - 1 for pl in plans for _, p, _ in pl["paths"]), default=0)
    snap_state: dict[str, Path | None] = {"path": None}
    with ExitStack() as stack:
        for hop in range(1, max_hop + 1):
            _execute_wave(
                hop, plans, graph=graph, ext_intel=ext_intel, old_tree=old_tree, new_tree=new_tree,
                sandbox=sb, allow_sandbox_exec=allow_sandbox_exec, limits=eff_policy.limits,
                snap_state=snap_state, stack=stack,
            )
    return tuple(
        PropagationReport(
            root_symbol=pl["root_q"], root_file=graph.symbols[pl["root_q"]].file,
            root_lineno=graph.symbols[pl["root_q"]].lineno, root_verdict_status=pl["sv"].status.value,
            verified_witness=pl["sv"].verified_witness,
            caller_impacts=tuple(r for r in pl["records"] if r is not None),
            cycles_detected=ext_intel.call_cycles if ext_intel else (),
            dynamic_boundaries=ext_intel.dynamic_boundaries if ext_intel else (),
        )
        for pl in plans
    )
