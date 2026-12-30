"""Causal caller propagation engine with batched fail-closed OsSandbox execution (Stage 3.1)."""

from __future__ import annotations

import json
import tempfile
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
from tracelens.impact.propagation_ast import (
    CallSiteAnalysis,
)
from tracelens.impact.propagation_ast import (
    collect_reverse_paths as _collect_reverse_paths,
)
from tracelens.impact.propagation_closure import (
    DualCallSiteAnalysis,
    InversionTargetSpec,
    analyze_caller_pair,
)
from tracelens.impact.propagation_compare import build_sandbox_outcome_record, merge_dual_sandbox_records
from tracelens.impact.propagation_sandbox import (
    CallerBatchJob,
    execute_caller_batch_in_sandbox,
    write_snapshot_tree,
)
from tracelens.path_guards import is_git_repo
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS, FunctionEffectProfile
from tracelens.semantic.effect_scope import RepoEffectIndex, analyze_caller_effects_pair
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.graph import ProjectGraph
from tracelens.source.graph_extensions import ExtendedGraphIntel


def _blocked_rec(
    base_args: dict[str, Any], cs: CallSiteAnalysis | None, epi: PropagationEpistemic, *,
    rel: CallerRelationshipKind = CallerRelationshipKind.POSSIBLE_INVOCATION,
    origin: InputOrigin | None = None, scope: str | None = None, unc: str = "",
) -> CallerImpactRecord:
    return CallerImpactRecord(
        **base_args, relationship=rel, propagation_status=epi, unaffected_scope=scope,
        arg_mapping_summary=cs.arg_mapping_summary if cs else "", inversion_status=cs.inversion_status if cs else "not_attempted",
        input_origin=origin, uncertainty=unc, param_provenance=cs.param_provenance if cs else (),
    )


def _static_or_blocked_record(
    base_args: dict[str, Any], dual: DualCallSiteAnalysis, sandbox: OsSandbox,
    eff_prof: FunctionEffectProfile, active_witness: dict[str, Any] | None, *, allow_sandbox_exec: bool,
) -> CallerImpactRecord | None:
    cs = dual.combined
    if cs.constant_mismatch and not cs.caught_in_try:
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.INFERRED,
            scope=f"constant_call_args_unreachable_for_witness:{json.dumps(active_witness)} (static check only; other paths untested)",
        )
    if eff_prof.has_blocking_sinks:
        sink_desc = eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.UNSUPPORTED,
            origin=InputOrigin.UNEXECUTABLE, unc=f"External/import/dynamic side-effect sink detected ({sink_desc}); caller execution skipped.",
        )
    if cs.exhaustive_unreachable and not cs.caught_in_try:
        return _blocked_rec(
            base_args, cs, PropagationEpistemic.INFERRED,
            scope=f"all_modeled_call_sites_unreachable_for_witness:{json.dumps(active_witness)} (exhaustive static CFG/Z3 check; deferred to P4)",
        )
    if not dual.candidates:
        unc_msg = f"Conservative witness inversion declined ({cs.inversion_status}: {cs.arg_mapping_summary})." if active_witness else "Conservative witness inversion declined (ambiguous mapping or missing chain witness)."
        return _blocked_rec(base_args, cs, PropagationEpistemic.INFERRED, unc=unc_msg)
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
    old_tree: dict[str, str], new_tree: dict[str, str], old_eff: RepoEffectIndex, new_eff: RepoEffectIndex,
    chain_w: dict[str, dict[str, Any]], witness_origin: InputOrigin | None, sandbox: OsSandbox, allow_sandbox_exec: bool,
    runtime_seeds: dict[str, dict[str, Any]] | None = None,
) -> tuple[CallerImpactRecord | None, list[CallerBatchJob], list[dict[str, Any]]]:
    c_info = graph.symbols[caller_sym]
    caller_short = caller_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in caller_sym else caller_sym
    api_sig = (ext_intel.public_api_signals or {}).get(caller_sym) if ext_intel else None
    base_args = dict(
        caller_symbol=caller_sym, caller_file=c_info.file, caller_lineno=c_info.lineno, hop_distance=len(path) - 1,
        call_path=path, public_api_evidence=api_sig.evidence if api_sig else (), public_api_confidence=api_sig.confidence if api_sig else "none",
    )
    if c_info.kind == "module" or edge_hint == "static_import_ref":
        return _blocked_rec(base_args, None, PropagationEpistemic.INFERRED, rel=CallerRelationshipKind.STATIC_REFERENCE, unc="Import/module reference only; call site not statically resolved."), [], []
    callee_sym = path[-2] if len(path) >= 2 else path[0]
    callee_short = callee_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in callee_sym else callee_sym
    callee_file = graph.symbols[callee_sym].file if callee_sym in graph.symbols else c_info.file
    active_w = chain_w.get(callee_sym) or {}
    t_spec = InversionTargetSpec(witness=dict(active_w))
    c_seeds = (runtime_seeds or {}).get(caller_sym) or (runtime_seeds or {}).get(caller_short)
    eff_prof = analyze_caller_effects_pair(caller_sym, old_tree, new_tree, graph, ext_intel, old_eff, new_eff)
    dual = analyze_caller_pair(
        caller_sym=caller_sym, caller_file=c_info.file, callee_sym=callee_sym, callee_file=callee_file,
        old_tree=old_tree, new_tree=new_tree, old_eff=old_eff, new_eff=new_eff,
        old_target=t_spec, new_target=t_spec, runtime_seeds=c_seeds,
    )
    blocked = _static_or_blocked_record(base_args, dual, sandbox, eff_prof, chain_w.get(callee_sym), allow_sandbox_exec=allow_sandbox_exec)
    if blocked is not None:
        return blocked, [], []
    jobs, metas = [], []
    for tag, cand, side_cs in dual.candidates:
        jid = f"r{root_idx}_s{slot_idx}_{tag}"
        jobs.append(CallerBatchJob(jid, c_info.file, caller_short, (callee_short, root_short), cand))
        metas.append({"root_idx": root_idx, "slot_idx": slot_idx, "caller_sym": caller_sym, "base_args": base_args, "cs": side_cs, "cand": cand, "origin": witness_origin, "eff": eff_prof, "jid": jid})
    return None, jobs, metas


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
    old_tree: dict[str, str], new_tree: dict[str, str], old_eff: RepoEffectIndex, new_eff: RepoEffectIndex,
    sandbox: OsSandbox, allow_sandbox_exec: bool, runtime_seeds: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[CallerBatchJob], list[dict[str, Any]]]:
    jobs: list[CallerBatchJob] = []
    job_metas: list[dict[str, Any]] = []
    for r_idx, pl in enumerate(plans):
        root_short = pl["root_q"].split(":", 1)[1].rsplit(".", 1)[-1] if ":" in pl["root_q"] else pl["root_q"]
        for s_idx, (csym, cpath, ehint) in enumerate(pl["paths"]):
            if (len(cpath) - 1) != hop:
                continue
            rec, slot_jobs, slot_metas = _prepare_wave_slot(
                root_idx=r_idx, slot_idx=s_idx, caller_sym=csym, path=cpath, edge_hint=ehint,
                root_short=root_short, graph=graph, ext_intel=ext_intel, old_tree=old_tree, new_tree=new_tree,
                old_eff=old_eff, new_eff=new_eff, chain_w=pl["chain_w"], witness_origin=pl["sv"].input_origin,
                sandbox=sandbox, allow_sandbox_exec=allow_sandbox_exec, runtime_seeds=runtime_seeds,
            )
            if rec is not None:
                pl["records"][s_idx] = rec
            else:
                jobs.extend(slot_jobs)
                job_metas.extend(slot_metas)
    return jobs, job_metas


def _execute_wave(
    hop: int, plans: list[dict[str, Any]], *, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    old_tree: dict[str, str], new_tree: dict[str, str], old_eff: RepoEffectIndex, new_eff: RepoEffectIndex,
    sandbox: OsSandbox, allow_sandbox_exec: bool, limits: Any, snap_state: dict[str, Path | None], stack: ExitStack,
    runtime_seeds: dict[str, dict[str, Any]] | None = None,
) -> None:
    jobs, job_metas = _collect_wave_jobs(
        hop, plans, graph=graph, ext_intel=ext_intel, old_tree=old_tree, new_tree=new_tree,
        old_eff=old_eff, new_eff=new_eff, sandbox=sandbox, allow_sandbox_exec=allow_sandbox_exec, runtime_seeds=runtime_seeds,
    )
    if not jobs:
        return
    if snap_state["path"] is None:
        td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tracelens_prop_"))
        snap_state["path"] = write_snapshot_tree(td, old_tree, new_tree)
    summary = execute_caller_batch_in_sandbox(sandbox, snap_state["path"], jobs, limits=limits)
    grouped: dict[tuple[int, int], tuple[dict[str, Any], list[CallerImpactRecord]]] = {}
    for jm in job_metas:
        cs: CallSiteAnalysis = jm["cs"]
        rec = build_sandbox_outcome_record(
            jm["base_args"], arg_mapping_summary=cs.arg_mapping_summary, inversion_status=cs.inversion_status,
            caller_input=jm["cand"], witness_origin=jm["origin"], payload=summary.results.get(jm["jid"]),
            effect_profile=jm.get("eff"), param_provenance=cs.param_provenance,
        )
        key = (jm["root_idx"], jm["slot_idx"])
        grouped.setdefault(key, (jm, []))[1].append(rec)
    for (r_idx, s_idx), (jm, recs) in grouped.items():
        merged = merge_dual_sandbox_records(recs)
        pl = plans[r_idx]
        pl["records"][s_idx] = merged
        if merged.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE and merged.tested_caller_input is not None:
            pl["chain_w"][jm["caller_sym"]] = merged.tested_caller_input


def _build_reports(graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None, plans: list[dict[str, Any]]) -> tuple[PropagationReport, ...]:
    return tuple(
        PropagationReport(
            root_symbol=pl["root_q"], root_file=graph.symbols[pl["root_q"]].file,
            root_lineno=graph.symbols[pl["root_q"]].lineno, root_verdict_status=pl["sv"].status.value,
            verified_witness=pl["sv"].verified_witness, caller_impacts=tuple(r for r in pl["records"] if r is not None),
            cycles_detected=ext_intel.call_cycles if ext_intel else (),
            dynamic_boundaries=ext_intel.dynamic_boundaries if ext_intel else (),
        )
        for pl in plans
    )


def propagate_behavioural_impact(
    repo_root: str, *, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    semantic_verdicts: list[SemanticVerdict] | tuple[SemanticVerdict, ...],
    semantic_metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    base_rev: str | None = None, head_rev: str | None = None,
    old_files: dict[str, str] | None = None, new_files: dict[str, str] | None = None,
    sandbox: OsSandbox | None = None, policy: ExecutionPolicy | None = None,
    runtime_seeds: dict[str, dict[str, Any]] | None = None,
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
    old_eff, new_eff = RepoEffectIndex(old_tree), RepoEffectIndex(new_tree)
    plans = _collect_root_plans(graph, ext_intel, semantic_verdicts, semantic_metadata)
    max_hop = max((len(p) - 1 for pl in plans for _, p, _ in pl["paths"]), default=0)
    snap_state: dict[str, Path | None] = {"path": None}
    with ExitStack() as stack:
        for hop in range(1, max_hop + 1):
            _execute_wave(
                hop, plans, graph=graph, ext_intel=ext_intel, old_tree=old_tree, new_tree=new_tree,
                old_eff=old_eff, new_eff=new_eff, sandbox=sb, allow_sandbox_exec=allow_sandbox_exec,
                limits=eff_policy.limits, snap_state=snap_state, stack=stack, runtime_seeds=runtime_seeds,
            )
    return _build_reports(graph, ext_intel, plans)
