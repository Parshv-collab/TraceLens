"""Causal caller propagation engine with batched fail-closed OsSandbox execution (Stage 3.1)."""

from __future__ import annotations

import dataclasses
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Sequence

from tracelens.contracts import (
    CallerImpactRecord,
    CallerRelationshipKind,
    DiscoveryBudget,
    InputOrigin,
    PropagationEpistemic,
    PropagationReport,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.correlation.graph_utils import _norm_file
from tracelens.impact.propagation_ast import CallSiteAnalysis
from tracelens.impact.propagation_bfs import collect_reverse_paths_with_meta
from tracelens.impact.propagation_binding import extract_callee_signature, find_fn_node
from tracelens.impact.propagation_closure import DualCallSiteAnalysis, analyze_caller_pair
from tracelens.impact.propagation_compare import build_sandbox_outcome_record, merge_dual_sandbox_records
from tracelens.impact.propagation_sandbox import (
    CallerBatchJob,
    execute_caller_batch_in_sandbox,
    mod_name_from_file,
    write_snapshot_tree,
)
from tracelens.path_guards import is_git_repo
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.constructor_hydrator import synthesize_constructor_blueprints
from tracelens.semantic.effect_rules import BLOCKING_EFFECT_KINDS, FunctionEffectProfile
from tracelens.semantic.effect_scope import analyze_caller_effects_pair
from tracelens.semantic.input_explorer import explore_callable_inputs
from tracelens.source.git_scope import changed_renames, is_test_file
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.graph import ProjectGraph
from tracelens.source.graph_extensions import ExtendedGraphIntel
from tracelens.source.snapshot_cache import GLOBAL_DISCOVERY_CACHE, SnapshotArtifactCache


def _blocked_rec(
    base_args: dict[str, Any], cs: CallSiteAnalysis | None, epi: PropagationEpistemic, *,
    rel: CallerRelationshipKind = CallerRelationshipKind.POSSIBLE_INVOCATION,
    origin: InputOrigin | None = None, scope: str | None = None, unc: str = "", extra_diag: dict[str, Any] | None = None,
) -> CallerImpactRecord:
    diag = {**(dict(cs.diagnostics) if cs else {}), **(extra_diag or {})}
    return CallerImpactRecord(
        **base_args, relationship=rel, propagation_status=epi, unaffected_scope=scope,
        arg_mapping_summary=cs.arg_mapping_summary if cs else "", inversion_status=cs.inversion_status if cs else "not_attempted",
        input_origin=origin, uncertainty=unc, param_provenance=cs.param_provenance if cs else (),
        inversion_diagnostics=diag,
    )


def _static_or_blocked_record(
    base_args: dict[str, Any], dual: DualCallSiteAnalysis, sandbox: OsSandbox,
    eff_prof: FunctionEffectProfile, active_witness: dict[str, Any] | None, *,
    allow_sandbox_exec: bool, extra_diag: dict[str, Any] | None = None, proof_ctx: dict[str, Any] | None = None,
) -> CallerImpactRecord | None:
    cs = dual.combined
    if eff_prof.has_blocking_sinks:
        sink_desc = eff_prof.format_chains(set(BLOCKING_EFFECT_KINDS))
        return _blocked_rec(base_args, cs, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE, unc=f"External/import/dynamic side-effect sink detected ({sink_desc}); caller execution skipped.", extra_diag=extra_diag)
    if (cs.exhaustive_unreachable or cs.constant_mismatch) and not cs.caught_in_try and not dual.candidates:
        from tracelens.impact.propagation_proof import evaluate_p4_blocked_gate
        epi, scope, unc, diag = evaluate_p4_blocked_gate(dual, eff_prof, active_witness, extra_diag, proof_ctx)
        return _blocked_rec(base_args, cs, epi, scope=scope, unc=unc, extra_diag=diag)
    if not dual.candidates:
        if cs.inversion_status == "unsupported_construct":
            return _blocked_rec(base_args, cs, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE, unc=f"Caller invocation unsupported ({cs.arg_mapping_summary}).", extra_diag=extra_diag)
        if cs.inversion_status in ("caller_only_in_new", "caller_only_in_old"):
            side = "new" if cs.inversion_status == "caller_only_in_new" else "old"
            return _blocked_rec(base_args, cs, PropagationEpistemic.INFERRED, unc=f"Caller present only in {side} revision ({cs.inversion_status}); cross-revision execution unavailable.", extra_diag=extra_diag)
        if cs.inversion_status == "deferred_not_executed":
            return _blocked_rec(base_args, cs, PropagationEpistemic.INFERRED, scope="deferred_call_not_invoked_at_caller_entry (lambda/generator requires caller-returned callable invocation)", unc=f"Deferred execution inside caller ({cs.arg_mapping_summary}).", extra_diag=extra_diag)
        unc_msg = f"Conservative witness inversion declined ({cs.inversion_status}: {cs.arg_mapping_summary})." if active_witness else "Conservative witness inversion declined (ambiguous mapping or missing chain witness)."
        return _blocked_rec(base_args, cs, PropagationEpistemic.INFERRED, unc=unc_msg, extra_diag=extra_diag)
    if not allow_sandbox_exec:
        return _blocked_rec(base_args, cs, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE, unc="Target execution disabled by ExecutionPolicy (requires allow_execution=True and allow_sandboxed_propagation=True).", extra_diag=extra_diag)
    if not sandbox.is_available():
        return _blocked_rec(base_args, cs, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE, unc="OS-level sandbox unavailable; caller comparison disabled.", extra_diag=extra_diag)
    return None


def _load_repo_revisions(repo_root: str, base_rev: str | None, head_rev: str | None, *, is_git: bool | None = None) -> tuple[dict[str, str], dict[str, str]]:
    git_flag = is_git_repo(repo_root) if is_git is None else is_git
    return load_revision_trees(repo_root, base_rev, head_rev, is_git=git_flag)


def _lookup_caller_seeds(seeds: dict[str, dict[str, Any]] | None, caller_sym: str, caller_short: str) -> dict[str, Any] | None:
    if not seeds:
        return None
    if caller_sym in seeds:
        return seeds[caller_sym]
    if all(":" not in k for k in seeds):
        return seeds.get(caller_short)
    return None


def _slot_target_and_seeds(
    ctx: dict[str, Any], caller_sym: str, callee_sym: str, c_file: str, callee_file: str,
    caller_qual: str, caller_short: str,
) -> tuple[str, str, str, str, Any, Any, Any, dict[str, Any] | None, dict[str, Any] | None, dict[str, Any]]:
    from tracelens.investigation.stage_propagation_context import build_target_specs_for_root
    rev_ren: dict[str, str] = ctx["reverse_renames"]
    old_cfile = rev_ren.get(c_file, c_file)
    old_efile = rev_ren.get(callee_file, callee_file)
    old_csym = f"{mod_name_from_file(old_cfile)}:{caller_qual}" if old_cfile != c_file else caller_sym
    ee_qual = callee_sym.split(":", 1)[1] if ":" in callee_sym else callee_sym
    old_eesym = f"{mod_name_from_file(old_efile)}:{ee_qual}" if old_efile != callee_file else callee_sym
    sv: SemanticVerdict = ctx["sv"]
    w = dict(ctx["chain_w"].get(callee_sym) or {})
    if w and w != (sv.verified_witness or {}):
        sv_use = SemanticVerdict(expr_old=sv.expr_old, expr_new=sv.expr_new, status=sv.status, reason=sv.reason, assumptions=sv.assumptions, verified_witness=w, input_origin=sv.input_origin)
    else:
        sv_use = SemanticVerdict(expr_old=sv.expr_old, expr_new=sv.expr_new, status=sv.status, reason=sv.reason, assumptions=sv.assumptions, verified_witness=w, replay_outcome=sv.replay_outcome, normalized_old=sv.normalized_old, normalized_new=sv.normalized_new, input_origin=sv.input_origin)
    old_t, new_t, dom = build_target_specs_for_root(sv_use, ctx["old_tree"].get(old_efile, ""), ee_qual, ctx["new_tree"].get(callee_file, ""), ee_qual)
    c_new_seeds = _lookup_caller_seeds(ctx["runtime_seeds"], caller_sym, caller_short)
    old_seeds_map = ctx["old_runtime_seeds"]
    c_old_seeds = _lookup_caller_seeds(old_seeds_map, old_csym, caller_short) if old_seeds_map is not None else c_new_seeds
    extra = {}
    if ctx["seed_conflicts"] and caller_sym in ctx["seed_conflicts"]:
        extra["seed_conflicts"] = list(ctx["seed_conflicts"][caller_sym])
    return old_cfile, old_efile, old_csym, old_eesym, old_t, new_t, dom, c_new_seeds, c_old_seeds, extra


def _build_slot_jobs(
    root_idx: int, slot_idx: int, dual: DualCallSiteAnalysis, c_file: str, caller_qual: str, caller_short: str,
    old_cfile: str, callee_short: str, root_short: str, old_tree: dict[str, str], new_tree: dict[str, str],
    base_args: dict[str, Any], caller_sym: str, slot_ctx: dict[str, Any], eff_prof: FunctionEffectProfile,
    extra_d: dict[str, Any], *, allow_constructor_hydration: bool = False,
) -> tuple[list[CallerBatchJob], list[dict[str, Any]]]:
    new_csig = extract_callee_signature(new_tree.get(c_file, ""), caller_qual)
    old_csig = extract_callee_signature(old_tree.get(old_cfile, ""), caller_qual)
    bp_new_d: dict[str, Any] | None = None
    bp_old_d: dict[str, Any] | None = None
    bp_note = ""
    if allow_constructor_hydration and new_csig and new_csig.owner_class and new_csig.method_kind in ("instance", "property"):
        bps_n, r_n = synthesize_constructor_blueprints(new_csig.owner_class, mod_name_from_file(c_file), new_tree.get(c_file, ""), repo_sources=new_tree)
        o_cls = (old_csig.owner_class if old_csig else new_csig.owner_class)
        bps_o, r_o = synthesize_constructor_blueprints(o_cls, mod_name_from_file(old_cfile), old_tree.get(old_cfile, ""), repo_sources=old_tree)
        if bps_n and bps_o:
            bp_new_d = bps_n[0].to_payload()
            bp_old_d = bps_o[0].to_payload()
            bp_note = f"constructor:{bps_n[0].provenance}"
        else:
            extra_d = {**extra_d, "constructor_unresolvable": r_n or r_o}
    jobs, metas = [], []
    for tag, cand, side_cs in dual.candidates:
        jid = f"r{root_idx}_s{slot_idx}_{tag}"
        jobs.append(CallerBatchJob(
            jid, c_file, caller_short, (callee_short, root_short), cand,
            old_caller_file=old_cfile, old_caller_short=caller_short,
            owner_class=new_csig.owner_class if new_csig else "", old_owner_class=old_csig.owner_class if old_csig else "",
            method_kind=new_csig.method_kind if new_csig else "", old_method_kind=old_csig.method_kind if old_csig else "",
            blueprint=bp_new_d, old_blueprint=bp_old_d,
        ))
        diag = {**dual.combined.diagnostics, **extra_d}
        if bp_note:
            diag["constructor_provenance"] = bp_note
        metas.append({"root_idx": root_idx, "slot_idx": slot_idx, "caller_sym": caller_sym, "base_args": base_args, "cs": side_cs, "comb_diag": diag, "cand": cand, "origin": slot_ctx["origin"], "eff": eff_prof, "jid": jid})
    return jobs, metas


def _try_forward_caller_candidates(
    caller_src: str, caller_qual: str, caller_short: str,
    new_tree: dict[str, str], allow_constructor_hydration: bool,
    c_file: str, *, probe_literals: Sequence[Any] = (),
) -> tuple[list[tuple[str, dict[str, Any], CallSiteAnalysis]], str]:
    sig = extract_callee_signature(caller_src, caller_qual)
    fn_node, _ = find_fn_node(caller_src, caller_qual)
    if sig is None or fn_node is None or sig.has_vararg or sig.has_kwarg:
        return [], ""
    if sig.method_kind == "instance" and not allow_constructor_hydration:
        return [], ""
    if sig.owner_class and sig.method_kind in ("instance", "property"):
        bps, br = synthesize_constructor_blueprints(sig.owner_class, mod_name_from_file(c_file), caller_src, repo_sources=new_tree)
        if not bps:
            return [], br
    ann_types = {
        a.arg: ("" if a.annotation is None else __import__("ast").unparse(a.annotation))
        for a in (*fn_node.args.posonlyargs, *fn_node.args.args, *fn_node.args.kwonlyargs)
        if a.arg in sig.all_named_params and a.annotation is not None
    }
    opt = set(sig.pure_defaults.keys())
    pos = [p for p in (*sig.posonly_params, *sig.pos_or_kw_params) if p in sig.all_named_params]
    kw = list(sig.kwonly_params)
    contract_samples: list[dict[str, Any]] = []
    if probe_literals and len(pos) + len(kw) == 1:
        only_p = pos[0] if pos else kw[0]
        for lit in probe_literals[:4]:
            contract_samples.append({only_p: [lit]})
            contract_samples.append({only_p: lit})
    generated = explore_callable_inputs(
        [fn_node], pos, kw, opt, ann_types,
        contract_inputs=None, observed_inputs=None,
        repo_sources=new_tree, target_short=caller_short, max_cases=10,
    )
    probe_tuples: list[tuple[dict[str, Any], str]] = [
        *((cs, "constant_dict_key_probe") for cs in contract_samples),
        *((gi.inputs, gi.selection_reason) for gi in generated),
    ]
    out: list[tuple[str, dict[str, Any], CallSiteAnalysis]] = []
    for idx, (inp_map, why) in enumerate(probe_tuples[:10]):
        cs_f = CallSiteAnalysis(
            has_call_site=True, return_used=True, caught_in_try=False, constant_mismatch=False,
            inversion_status="forward_explored", caller_input=inp_map,
            arg_mapping_summary=f"forward_caller_probe ({why})",
        )
        out.append((f"fwd{idx}", inp_map, cs_f))
    return out, ""


def _prepare_wave_slot(
    *, root_idx: int, slot_idx: int, caller_sym: str, path: tuple[str, ...], edge_hint: str,
    root_short: str, slot_ctx: dict[str, Any], allow_sandbox_exec: bool,
    allow_constructor_hydration: bool = False, allow_forward_caller_exploration: bool = False,
) -> tuple[CallerImpactRecord | None, list[CallerBatchJob], list[dict[str, Any]]]:
    graph, ext_intel = slot_ctx["graph"], slot_ctx["ext_intel"]
    c_info = graph.symbols[caller_sym]
    caller_qual = caller_sym.split(":", 1)[1] if ":" in caller_sym else caller_sym
    caller_short = caller_qual.rsplit(".", 1)[-1]
    api_sig = (ext_intel.public_api_signals or {}).get(caller_sym) if ext_intel else None
    base_args = dict(caller_symbol=caller_sym, caller_file=c_info.file, caller_lineno=c_info.lineno, hop_distance=len(path) - 1, call_path=path, public_api_evidence=api_sig.evidence if api_sig else (), public_api_confidence=api_sig.confidence if api_sig else "none")
    if c_info.kind == "module" or edge_hint == "static_import_ref":
        return _blocked_rec(base_args, None, PropagationEpistemic.INFERRED, rel=CallerRelationshipKind.STATIC_REFERENCE, unc="Import/module reference only; call site not statically resolved."), [], []
    callee_sym = path[-2] if len(path) >= 2 else path[0]
    if callee_sym not in slot_ctx["chain_w"] and path[0] in slot_ctx["chain_w"]:
        callee_sym = path[0]
    callee_short = callee_sym.split(":", 1)[1].rsplit(".", 1)[-1] if ":" in callee_sym else callee_sym
    callee_file = graph.symbols[callee_sym].file if callee_sym in graph.symbols else c_info.file
    old_cfile, old_efile, old_csym, old_eesym, old_t, new_t, dom, c_new_seeds, c_old_seeds, extra_d = _slot_target_and_seeds(slot_ctx, caller_sym, callee_sym, c_info.file, callee_file, caller_qual, caller_short)
    old_tree, new_tree = slot_ctx["old_tree"], slot_ctx["new_tree"]
    eff_prof = analyze_caller_effects_pair(caller_sym, old_tree, new_tree, graph, ext_intel, slot_ctx["old_eff"], slot_ctx["new_eff"], old_graph=slot_ctx["old_graph"], old_ext_intel=slot_ctx["old_ext_intel"], old_caller_sym=old_csym)
    if slot_ctx.get("is_constant_plan"):
        fwd_cands, fwd_err = _try_forward_caller_candidates(
            new_tree.get(c_info.file, ""), caller_qual, caller_short, new_tree,
            allow_constructor_hydration, c_info.file,
            probe_literals=slot_ctx.get("probe_literals") or (),
        )
        if not allow_sandbox_exec:
            cs_const = CallSiteAnalysis(True, True, False, False, "forward_explored" if fwd_cands else "not_attempted", None, f"Constant/config reader ({edge_hint})")
            return _blocked_rec(base_args, cs_const, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE, unc="Target execution disabled by ExecutionPolicy (requires allow_execution=True and allow_sandboxed_propagation=True).", extra_diag=extra_d), [], []
        if not slot_ctx["sandbox"].is_available():
            cs_const = CallSiteAnalysis(True, True, False, False, "forward_explored" if fwd_cands else "not_attempted", None, f"Constant/config reader ({edge_hint})")
            return _blocked_rec(base_args, cs_const, PropagationEpistemic.UNSUPPORTED, origin=InputOrigin.UNEXECUTABLE, unc="OS-level sandbox unavailable; caller comparison disabled.", extra_diag=extra_d), [], []
        if not fwd_cands:
            cs_const = CallSiteAnalysis(True, True, False, False, "ambiguous_not_inverted", None, fwd_err or f"Unable to synthesize forward inputs for {caller_short}")
            return _blocked_rec(base_args, cs_const, PropagationEpistemic.INFERRED, unc=cs_const.arg_mapping_summary, extra_diag=extra_d), [], []
        dual_const = DualCallSiteAnalysis(fwd_cands[0][2], fwd_cands[0][2], tuple(fwd_cands), True, "constant_forward_exploration", fwd_cands[0][2])
        jobs, metas = _build_slot_jobs(root_idx, slot_idx, dual_const, c_info.file, caller_qual, caller_short, old_cfile, caller_short, caller_short, old_tree, new_tree, base_args, caller_sym, slot_ctx, eff_prof, extra_d, allow_constructor_hydration=allow_constructor_hydration)
        return None, jobs, metas

    dual = analyze_caller_pair(caller_sym=caller_sym, caller_file=c_info.file, callee_sym=callee_sym, callee_file=callee_file, old_tree=old_tree, new_tree=new_tree, old_eff=slot_ctx["old_eff"], new_eff=slot_ctx["new_eff"], old_target=old_t, new_target=new_t, old_callee_file=old_efile, old_caller_file=old_cfile, old_caller_sym=old_csym, old_callee_sym=old_eesym, dom=dom, runtime_seeds=c_new_seeds, old_runtime_seeds=c_old_seeds)
    cs = dual.combined
    new_csig_chk = extract_callee_signature(new_tree.get(c_info.file, ""), caller_qual)
    if (allow_forward_caller_exploration and not dual.candidates and not eff_prof.has_blocking_sinks
        and not cs.exhaustive_unreachable and not cs.constant_mismatch
        and cs.inversion_status not in ("caller_only_in_new", "caller_only_in_old", "deferred_not_executed")):
        can_fwd = allow_constructor_hydration or new_csig_chk is None or new_csig_chk.method_kind != "instance"
        if can_fwd:
            fwd_cands, _ = _try_forward_caller_candidates(new_tree.get(c_info.file, ""), caller_qual, caller_short, new_tree, allow_constructor_hydration, c_info.file)
            if fwd_cands:
                dual = DualCallSiteAnalysis(fwd_cands[0][2], fwd_cands[0][2], tuple(fwd_cands), True, "forward_caller_exploration_fallback", fwd_cands[0][2])
    from tracelens.impact.propagation_proof import make_proof_ctx
    proof_ctx = make_proof_ctx(slot_ctx, dom, old_tree, new_tree, old_cfile, c_info.file, old_efile, callee_file, old_csym, caller_sym, old_eesym, callee_sym)
    blocked = _static_or_blocked_record(base_args, dual, slot_ctx["sandbox"], eff_prof, slot_ctx["chain_w"].get(callee_sym), allow_sandbox_exec=allow_sandbox_exec, extra_diag=extra_d, proof_ctx=proof_ctx)
    if blocked is not None:
        return blocked, [], []
    jobs, metas = _build_slot_jobs(root_idx, slot_idx, dual, c_info.file, caller_qual, caller_short, old_cfile, callee_short, root_short, old_tree, new_tree, base_args, caller_sym, slot_ctx, eff_prof, extra_d, allow_constructor_hydration=allow_constructor_hydration)
    return None, jobs, metas


def _collect_constant_root_plans(
    graph: ProjectGraph,
    ext_intel: ExtendedGraphIntel | None,
    constant_edits: Sequence[dict[str, Any]],
    seen_roots: set[str],
) -> list[dict[str, Any]]:
    plans: list[dict[str, Any]] = []
    for ce in constant_edits:
        cfile = _norm_file(str(ce.get("file") or "")) or str(ce.get("file") or "")
        csym = str(ce.get("symbol") or "")
        ekind = str(ce.get("edit_kind") or "")
        if not cfile or not csym:
            continue
        mod_q = next((qn for qn, inf in graph.symbols.items() if inf.kind == "module" and (_norm_file(inf.file) or inf.file) == cfile), None)
        if not mod_q:
            continue
        root_key = f"{mod_q}:{csym}"
        if root_key in seen_roots:
            continue
        seen_roots.add(root_key)
        paths: list[tuple[str, tuple[str, ...], str]] = []
        seen_callers: set[str] = set()
        if ekind == "decorator_modified":
            fn_q = f"{mod_q}:{csym}"
            if fn_q in graph.symbols:
                paths.append((fn_q, (root_key, fn_q), "decorator_modified"))
                seen_callers.add(fn_q)
        else:
            bare = csym.rsplit(".", 1)[-1]
            qual_ref = f"{mod_q}:{bare}"
            for qn, inf in sorted(graph.symbols.items()):
                if qn in seen_callers or inf.kind not in ("function", "method") or is_test_file(inf.file):
                    continue
                if qual_ref in inf.refs or bare in inf.refs or (ekind == "class_attr_modified" and qn.startswith(f"{mod_q}:{csym.split('.', 1)[0]}.")) or (mod_q in graph.imports.get(qn.split(":", 1)[0], ()) and bare in inf.refs):
                    seen_callers.add(qn)
                    paths.append((qn, (root_key, qn), ekind))
        if not paths:
            continue
        sv_stub = SemanticVerdict(
            expr_old=str(ce.get("old_expr") or csym),
            expr_new=str(ce.get("new_expr") or csym),
            status=VerdictStatus.DIFFERENT,
            reason=f"{ekind}: {csym} ({ce.get('old_expr')} -> {ce.get('new_expr')})",
            input_origin=InputOrigin.STATISTICALLY_INFERRED,
        )
        plans.append({
            "root_q": root_key, "root_file": cfile, "root_lineno": int(ce.get("lineno_new") or 1),
            "sv": sv_stub, "paths": paths[:16], "chain_w": {},
            "records": [None] * min(len(paths), 16), "total_discovered": len(paths),
            "caller_capped": len(paths) > 16, "hop_capped": False, "is_constant_plan": True,
            "probe_literals": tuple(ce.get("probe_literals") or ()),
        })
    return plans


def _collect_root_plans(
    graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    semantic_verdicts: list[SemanticVerdict] | tuple[SemanticVerdict, ...],
    semantic_metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *, constant_edits: Sequence[dict[str, Any]] = (),
    max_callers: int = 16, max_hops: int = 4, max_roots: int = 24,
) -> list[dict[str, Any]]:
    plans, seen_roots = [], set()
    for idx, sv in enumerate(semantic_verdicts):
        meta = semantic_metadata[idx] if idx < len(semantic_metadata) else {}
        vfile = _norm_file(str(meta.get("file") or "")) or str(meta.get("file") or "")
        vsym_raw = str(meta.get("symbol") or "")
        root_q = next((qn for qn, inf in graph.symbols.items() if (_norm_file(inf.file) or inf.file) == vfile and (qn == vsym_raw or qn.endswith(f":{vsym_raw}") or qn.endswith(f".{vsym_raw}"))), None)
        if not root_q or root_q in seen_roots:
            continue
        seen_roots.add(root_q)
        all_paths, hop_capped = collect_reverse_paths_with_meta(root_q, graph, ext_intel, max_hops=max_hops)
        paths = all_paths[:max_callers]
        chain_w = {root_q: dict(sv.verified_witness)} if isinstance(sv.verified_witness, dict) else {}
        plans.append({
            "root_q": root_q, "root_file": graph.symbols[root_q].file, "root_lineno": graph.symbols[root_q].lineno,
            "sv": sv, "paths": paths, "chain_w": chain_w,
            "records": [None] * len(paths), "total_discovered": len(all_paths),
            "max_callers": max_callers, "max_hops": max_hops,
            "caller_capped": len(all_paths) > max_callers, "hop_capped": hop_capped,
            "is_constant_plan": False, "budget_note": "",
        })
    plans.extend(_collect_constant_root_plans(graph, ext_intel, constant_edits, seen_roots))
    if len(plans) > max_roots:
        kept = plans[:max_roots]
        for kp in kept:
            kp["budget_note"] = f"DiscoveryBudget capped propagation roots at {max_roots} of {len(plans)} discovered root(s)."
        return kept
    return plans


def _execute_wave(
    hop: int, plans: list[dict[str, Any]], *, wave_ctx: dict[str, Any], allow_sandbox_exec: bool, limits: Any,
    snap_state: dict[str, Path | None], stack: ExitStack,
    allow_constructor_hydration: bool = False, allow_forward_caller_exploration: bool = False,
) -> None:
    jobs: list[CallerBatchJob] = []
    job_metas: list[dict[str, Any]] = []
    for r_idx, pl in enumerate(plans):
        root_short = pl["root_q"].split(":", 1)[1].rsplit(".", 1)[-1] if ":" in pl["root_q"] else pl["root_q"]
        slot_origin = pl["sv"].input_origin if not pl.get("is_constant_plan") else InputOrigin.STATISTICALLY_INFERRED
        slot_ctx = {**wave_ctx, "sv": pl["sv"], "chain_w": pl["chain_w"], "origin": slot_origin, "is_constant_plan": bool(pl.get("is_constant_plan")), "probe_literals": tuple(pl.get("probe_literals") or ())}
        for s_idx, (csym, cpath, ehint) in enumerate(pl["paths"]):
            if (len(cpath) - 1) != hop:
                continue
            rec, s_jobs, s_metas = _prepare_wave_slot(
                root_idx=r_idx, slot_idx=s_idx, caller_sym=csym, path=cpath, edge_hint=ehint,
                root_short=root_short, slot_ctx=slot_ctx, allow_sandbox_exec=allow_sandbox_exec,
                allow_constructor_hydration=allow_constructor_hydration,
                allow_forward_caller_exploration=allow_forward_caller_exploration,
            )
            if rec is not None:
                pl["records"][s_idx] = rec
            else:
                jobs.extend(s_jobs)
                job_metas.extend(s_metas)
    if not jobs:
        return
    if snap_state["path"] is None:
        td = stack.enter_context(tempfile.TemporaryDirectory(prefix="tracelens_prop_"))
        snap_state["path"] = write_snapshot_tree(td, wave_ctx["old_tree"], wave_ctx["new_tree"])
    summary = execute_caller_batch_in_sandbox(wave_ctx["sandbox"], snap_state["path"], jobs, limits=limits)
    grouped: dict[tuple[int, int], tuple[dict[str, Any], list[CallerImpactRecord]]] = {}
    for jm in job_metas:
        cs: CallSiteAnalysis = jm["cs"]
        orig_use = InputOrigin.STATISTICALLY_INFERRED if cs.inversion_status == "forward_explored" else jm["origin"]
        rec = build_sandbox_outcome_record(jm["base_args"], arg_mapping_summary=cs.arg_mapping_summary, inversion_status=cs.inversion_status, caller_input=jm["cand"], witness_origin=orig_use, payload=summary.results.get(jm["jid"]), effect_profile=jm.get("eff"), param_provenance=cs.param_provenance, inversion_diagnostics={**cs.diagnostics, **(jm.get("comb_diag") or {})})
        grouped.setdefault((jm["root_idx"], jm["slot_idx"]), (jm, []))[1].append(rec)
    for (r_idx, s_idx), (jm, recs) in grouped.items():
        merged = merge_dual_sandbox_records(recs)
        plans[r_idx]["records"][s_idx] = merged
        if merged.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE and merged.tested_caller_input is not None:
            plans[r_idx]["chain_w"][jm["caller_sym"]] = merged.tested_caller_input


def _plan_limitations(pl: dict[str, Any], ext_intel: ExtendedGraphIntel | None) -> tuple[str, ...]:
    lims: list[str] = []
    max_c = int(pl.get("max_callers") or 16)
    max_h = int(pl.get("max_hops") or 4)
    if pl.get("caller_capped"):
        lims.append(f"Caller propagation truncated at {max_c} of {pl.get('total_discovered', max_c)} discovered callers (max_callers={max_c}).")
    if pl.get("hop_capped"):
        lims.append(f"Reverse BFS propagation stopped at max_hops={max_h}; deeper callers not traversed.")
    if pl.get("budget_note"):
        lims.append(str(pl["budget_note"]))
    if ext_intel and ext_intel.dynamic_boundaries:
        lims.append(f"{len(ext_intel.dynamic_boundaries)} dynamic/indirect dispatch boundary site(s) limit static call resolution.")
    return tuple(lims)


def _build_reports(graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None, plans: list[dict[str, Any]]) -> tuple[PropagationReport, ...]:
    return tuple(
        PropagationReport(
            root_symbol=pl["root_q"],
            root_file=pl.get("root_file") or graph.symbols[pl["root_q"]].file,
            root_lineno=int(pl.get("root_lineno") or graph.symbols[pl["root_q"]].lineno),
            root_verdict_status=pl["sv"].status.value,
            verified_witness=pl["sv"].verified_witness, caller_impacts=tuple(r for r in pl["records"] if r is not None),
            cycles_detected=ext_intel.call_cycles if ext_intel else (),
            dynamic_boundaries=ext_intel.dynamic_boundaries if ext_intel else (),
            limitations=_plan_limitations(pl, ext_intel),
        )
        for pl in plans
    )


def _resolve_snapshot_context(
    repo_root: str, base_rev: str | None, head_rev: str | None,
    old_files: dict[str, str] | None, new_files: dict[str, str] | None,
    reverse_renames: dict[str, str] | None, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    sandbox: OsSandbox | None, runtime_seeds: dict[str, dict[str, Any]] | None,
    old_runtime_seeds: dict[str, dict[str, Any]] | None, seed_conflicts: dict[str, list[str]] | None,
    snapshot_cache: SnapshotArtifactCache | None = None,
) -> dict[str, Any]:
    old_tree, new_tree = (
        ({k.replace("\\", "/"): v for k, v in old_files.items()}, {k.replace("\\", "/"): v for k, v in new_files.items()})
        if (old_files is not None and new_files is not None) else _load_repo_revisions(repo_root, base_rev, head_rev)
    )
    rev_ren = dict(reverse_renames) if reverse_renames is not None else (
        {v: k for k, v in changed_renames(repo_root, base=base_rev, head=head_rev or None).items()}
        if (is_git_repo(repo_root) and base_rev and base_rev != (head_rev or "HEAD")) else {}
    )
    cache = snapshot_cache or GLOBAL_DISCOVERY_CACHE
    new_bun = cache.get_or_build(repo_root, new_tree, prebuilt_graph=graph, prebuilt_ext=ext_intel)
    old_bun = new_bun if old_tree == new_tree else cache.get_or_build(repo_root, old_tree)
    return {
        "graph": graph, "ext_intel": new_bun.ext_intel, "old_graph": old_bun.graph, "old_ext_intel": old_bun.ext_intel,
        "old_tree": old_tree, "new_tree": new_tree, "old_eff": old_bun.eff_index, "new_eff": new_bun.eff_index,
        "sandbox": sandbox or OsSandbox(), "reverse_renames": rev_ren, "runtime_seeds": runtime_seeds,
        "old_runtime_seeds": old_runtime_seeds, "seed_conflicts": seed_conflicts,
        "base_rev": base_rev, "head_rev": head_rev,
    }


def propagate_behavioural_impact(
    repo_root: str, *, graph: ProjectGraph, ext_intel: ExtendedGraphIntel | None,
    semantic_verdicts: list[SemanticVerdict] | tuple[SemanticVerdict, ...],
    semantic_metadata: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    base_rev: str | None = None, head_rev: str | None = None,
    old_files: dict[str, str] | None = None, new_files: dict[str, str] | None = None,
    sandbox: OsSandbox | None = None, policy: ExecutionPolicy | None = None,
    runtime_seeds: dict[str, dict[str, Any]] | None = None,
    old_runtime_seeds: dict[str, dict[str, Any]] | None = None,
    reverse_renames: dict[str, str] | None = None,
    seed_conflicts: dict[str, list[str]] | None = None,
    constant_edits: Sequence[dict[str, Any]] = (),
    allow_constructor_hydration: bool | None = None,
    allow_forward_caller_exploration: bool | None = None,
    budget: DiscoveryBudget | None = None,
    snapshot_cache: SnapshotArtifactCache | None = None,
) -> tuple[PropagationReport, ...]:
    """Trace and sandbox-verify how each changed function or constant propagates across hop waves."""
    eff_policy = policy or ExecutionPolicy()
    eff_budget = budget or DiscoveryBudget()
    allow_sandbox_exec = bool(eff_policy.allow_execution and eff_policy.allow_sandboxed_propagation)
    hydr_flag = bool(eff_policy.allow_constructor_hydration if allow_constructor_hydration is None else allow_constructor_hydration)
    fwd_flag = bool(eff_policy.allow_forward_caller_exploration if allow_forward_caller_exploration is None else allow_forward_caller_exploration)
    eff_limits = (
        dataclasses.replace(
            eff_policy.limits,
            timeout_s=float(eff_budget.per_job_timeout_s),
            max_memory_mb=int(eff_budget.max_memory_mb),
        )
        if budget is not None
        else eff_policy.limits
    )
    wave_ctx = _resolve_snapshot_context(
        repo_root, base_rev, head_rev, old_files, new_files, reverse_renames, graph, ext_intel,
        sandbox, runtime_seeds, old_runtime_seeds, seed_conflicts, snapshot_cache=snapshot_cache,
    )
    plans = _collect_root_plans(
        graph, ext_intel, semantic_verdicts, semantic_metadata,
        constant_edits=constant_edits,
        max_callers=eff_budget.max_callers_per_root,
        max_hops=eff_budget.max_hops,
        max_roots=eff_budget.max_callables,
    )
    max_hop = max((len(p) - 1 for pl in plans for _, p, _ in pl["paths"]), default=0)
    snap_state: dict[str, Path | None] = {"path": None}
    started = time.monotonic()
    with ExitStack() as stack:
        for hop in range(1, max_hop + 1):
            if budget is not None and (time.monotonic() - started) > eff_budget.total_timeout_s:
                for pl in plans:
                    pl["budget_note"] = (
                        f"DiscoveryBudget total_timeout_s={eff_budget.total_timeout_s}s reached; "
                        "remaining propagation waves deferred (status remains UNKNOWN)."
                    )
                break
            _execute_wave(
                hop, plans, wave_ctx=wave_ctx, allow_sandbox_exec=allow_sandbox_exec, limits=eff_limits,
                snap_state=snap_state, stack=stack,
                allow_constructor_hydration=hydr_flag, allow_forward_caller_exploration=fwd_flag,
            )
    return _build_reports(graph, ext_intel, plans)
