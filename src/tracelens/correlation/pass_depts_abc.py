"""Registered correlation passes for Departments A, B, and C."""

from __future__ import annotations

from typing import Any

from tracelens.contracts import EpistemicStatus, EvidenceNode
from tracelens.correlation.graph_models import GraphBuildContext
from tracelens.correlation.graph_utils import (
    _BASELINE_INFO_REASONS,
    _as_dict,
    _epistemic_for_semantic,
    _ev_id,
    _is_incomplete_runtime,
    _norm_file,
    _norm_symbol,
    _normalize_verdict_item,
    _parse_runtime_comparison_refs,
    redact_preserving_schema,
)
from tracelens.correlation.registry import register_correlation_pass


def _add_source_change_nodes(ctx: GraphBuildContext) -> None:
    if ctx.source_change is None:
        return
    for fc in ctx.source_change.files:
        nf = _norm_file(fc.rel_path) or fc.rel_path
        nid = _ev_id("A", {"kind": "source_file", "file": nf, "sha256": fc.sha256})
        fn_node = ctx.add_node(
            EvidenceNode(
                evidence_id=nid, department="A", epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                kind="source_file", title=f"Source file {nf}",
                summary=f"{nf} ({len(fc.spans)} AST spans, sha256={fc.sha256[:10]})",
                file=nf, commit=ctx.source_change.head_rev, confidence="high" if not fc.syntax_error else "low",
                uncertainty=(f"SyntaxError: {fc.syntax_error}",) if fc.syntax_error else (),
                payload={"sha256": fc.sha256, "changed_lines": list(fc.changed_lines)},
            )
        )
        ctx.source_file_nodes[nf] = fn_node
        for sp in fc.spans:
            if sp.kind not in ("function", "async_function", "method", "class"):
                continue
            sp_nid = _ev_id("A", {"kind": "ast_span", "file": nf, "name": sp.name, "lineno": sp.lineno, "sig": sp.signature})
            sp_node = ctx.add_node(
                EvidenceNode(
                    evidence_id=sp_nid, department="A", epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                    kind="ast_span", title=f"AST {sp.kind} {sp.name}",
                    summary=ctx.policy.redact_text(f"{nf}:{sp.lineno}-{sp.end_lineno} {sp.kind} {sp.name}"),
                    file=nf, lineno=sp.lineno, symbol=sp.name, commit=ctx.source_change.head_rev,
                    confidence="high", payload={"end_lineno": sp.end_lineno, "ast_kind": sp.kind},
                )
            )
            ctx.source_span_nodes.append(sp_node)
            ctx.add_edge(fn_node.evidence_id, sp_node.evidence_id, "contains", f"File {nf} defines {sp.name} at line {sp.lineno}", (nf, sp.name))


def _add_project_graph_and_impact(ctx: GraphBuildContext) -> None:
    sg_dict = _as_dict(ctx.source_graph)
    for qn, sym_d in sorted((sg_dict.get("symbols") or {}).items()):
        if not isinstance(sym_d, dict):
            continue
        sf = _norm_file(sym_d.get("file"))
        nid = _ev_id("A", {"kind": "project_symbol", "qualname": qn, "file": sf, "lineno": sym_d.get("lineno")})
        s_node = ctx.add_node(
            EvidenceNode(
                evidence_id=nid, department="A", epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
                kind="project_symbol", title=f"Symbol {qn}",
                summary=f"{qn} ({sym_d.get('kind', 'symbol')}) at {sf}:{sym_d.get('lineno')}",
                file=sf, lineno=sym_d.get("lineno"), symbol=qn, confidence="high",
                payload={"end_lineno": sym_d.get("end_lineno"), "calls": list(sym_d.get("calls") or ())},
            )
        )
        ctx.source_symbol_nodes[qn] = s_node
        if sf and sf in ctx.source_file_nodes:
            ctx.add_edge(ctx.source_file_nodes[sf].evidence_id, s_node.evidence_id, "contains", f"File {sf} contains symbol {qn}", (sf, qn))
    imp_dict = _as_dict(ctx.impact_analysis)
    if not imp_dict:
        return
    imp_id = str(imp_dict.get("evidence_id") or _ev_id("A", {"kind": "change_impact", "direct": imp_dict.get("directly_changed_symbols", [])}))
    direct_syms, aff_syms, aff_files = tuple(imp_dict.get("directly_changed_symbols") or ()), tuple(imp_dict.get("affected_symbols") or ()), tuple(imp_dict.get("affected_files") or ())
    ctx.impact_node = ctx.add_node(
        EvidenceNode(
            evidence_id=imp_id, department="A", epistemic_status=EpistemicStatus.CORRELATED,
            kind="change_impact", title="Transitive change impact",
            summary=f"{len(direct_syms)} directly changed symbol(s), {len(aff_syms)} affected symbol(s) across {len(aff_files)} file(s)",
            confidence="medium", uncertainty=("Static call/import resolution may mark dynamic dispatches unresolved.",),
            payload=redact_preserving_schema(imp_dict, ctx.policy),
        )
    )
    for qn in (*direct_syms, *aff_syms):
        if qn in ctx.source_symbol_nodes:
            sn = ctx.source_symbol_nodes[qn]
            ctx.add_edge(sn.evidence_id, ctx.impact_node.evidence_id, "impacts", f"Symbol {qn} ({sn.file}) is in change impact graph", (qn, sn.file or ""))


@register_correlation_pass("dept_a_source", order=10)
def run_dept_a_pass(ctx: GraphBuildContext) -> None:
    """Populate Department A source, AST span, symbol, and impact nodes."""
    _add_source_change_nodes(ctx)
    _add_project_graph_and_impact(ctx)


@register_correlation_pass("dept_b_semantic", order=20)
def run_dept_b_pass(ctx: GraphBuildContext) -> None:
    """Populate Department B semantic verdict nodes."""
    meta_list = list(ctx.semantic_metadata or ())
    for idx, raw_v in enumerate(ctx.semantic_verdicts or ()):
        meta_item = meta_list[idx] if idx < len(meta_list) and isinstance(meta_list[idx], dict) else None
        vd, vf, vsym, vline, vcommit = _normalize_verdict_item(raw_v, meta_item)
        epi, conf, unc = _epistemic_for_semantic(vd)
        vid = str(vd.get("evidence_id") or _ev_id("B", {"idx": idx, "old": vd.get("expr_old"), "new": vd.get("expr_new"), "file": vf, "symbol": vsym, "lineno": vline}))
        st_str = str(vd.get("status", "UNKNOWN"))
        sem_node = ctx.add_node(
            EvidenceNode(
                evidence_id=vid, department="B", epistemic_status=epi, kind="semantic_verdict",
                title=f"Semantic {st_str}" + (f" ({_norm_symbol(vsym)})" if vsym else ""),
                summary=ctx.policy.redact_text(f"[{st_str}] '{vd.get('expr_old', '')}' vs '{vd.get('expr_new', '')}': {vd.get('reason', '')}"),
                file=vf, lineno=vline, symbol=vsym, commit=vcommit, confidence=conf, uncertainty=unc,
                payload=redact_preserving_schema({"verdict_status": st_str, "solver_backend": vd.get("solver_backend"), "verified_witness": vd.get("verified_witness"), "replay_diverged": (vd.get("replay_outcome") or {}).get("diverged")}, ctx.policy),
            )
        )
        ctx.semantic_nodes.append(sem_node)


def _add_runtime_record_node(ctx: GraphBuildContext, idx: int, raw_rec: Any) -> None:
    rd = _as_dict(raw_rec)
    rt = rd.get("runtime") if isinstance(rd.get("runtime"), dict) else rd
    run_id = str(rt.get("run_id") or f"run-{idx + 1}")
    inc, reasons = _is_incomplete_runtime(rt)
    funcs = [(_norm_file(fp), fn) for fp, fn in (rt.get("functions_executed") or ()) if fp and fn]
    excs = redact_preserving_schema(list(rt.get("exceptions") or ()), ctx.policy)
    traced_files = sorted({fp for fp, _ in funcs if fp} | ({_norm_file(rt.get("entry"))} - {None}))
    unc_list = [f"Trace missing-event reason: {r}" for r in reasons if r not in _BASELINE_INFO_REASONS]
    if inc and not unc_list:
        unc_list.append("Runtime record marked incomplete/truncated/corrupt.")
    unc_list.append("Observed execution covers executed inputs only (not general equivalence).")
    epi = EpistemicStatus.UNKNOWN_UNSUPPORTED if inc else EpistemicStatus.DIRECTLY_OBSERVED
    conf = "low" if inc else ("medium" if int(rt.get("threads_observed", 1) or 1) > 1 else "high")
    rn_id = _ev_id("C", {"kind": "runtime_record", "run_id": run_id, "ts": rt.get("timestamp_utc", "")})
    rn = ctx.add_node(
        EvidenceNode(
            evidence_id=rn_id, department="C", epistemic_status=epi, kind="runtime_record",
            title=f"Runtime trace {run_id}",
            summary=ctx.policy.redact_text(f"entry={rt.get('entry', '?')}, exit={rt.get('exit_status')}, funcs={len(funcs)}, excs={len(excs)}, complete={rt.get('complete')}"),
            file=_norm_file(rt.get("entry")), confidence=conf, uncertainty=tuple(unc_list),
            payload=redact_preserving_schema({"run_id": run_id, "timestamp_utc": rt.get("timestamp_utc"), "incomplete": inc, "missing_event_reasons": reasons, "functions_executed": funcs, "traced_files": traced_files, "exceptions": excs}, ctx.policy),
        )
    )
    ctx.runtime_record_nodes.append(rn)


@register_correlation_pass("dept_c_runtime", order=30)
def run_dept_c_pass(ctx: GraphBuildContext) -> None:
    """Populate Department C runtime record and runtime comparison nodes."""
    for idx, raw_rec in enumerate(ctx.runtime_records or ()):
        _add_runtime_record_node(ctx, idx, raw_rec)
    if ctx.runtime_comparison is None:
        return
    rc_clean = redact_preserving_schema(ctx.runtime_comparison, ctx.policy)
    labels = [str(lb) for lb in (rc_clean.get("labels") or ())]
    refs = _parse_runtime_comparison_refs(rc_clean)
    mer = rc_clean.get("missing_event_reasons") or {}
    all_reasons = [*(mer.get("previous") or ()), *(mer.get("current") or ())] if isinstance(mer, dict) else []
    sig_reasons = [str(r) for r in all_reasons if str(r) not in _BASELINE_INFO_REASONS]
    is_insuff = "Insufficient evidence" in labels or bool(sig_reasons)
    unc_rc = list((rc_clean.get("observed_vs_guaranteed") or {}).get("caveats") or ())
    if sig_reasons:
        unc_rc.append(f"Incomplete trace reasons: {', '.join(sorted(set(sig_reasons)))}")
    rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": labels})
    ctx.runtime_cmp_node = ctx.add_node(
        EvidenceNode(
            evidence_id=rc_id, department="C",
            epistemic_status=EpistemicStatus.UNKNOWN_UNSUPPORTED if is_insuff else EpistemicStatus.CORRELATED,
            kind="runtime_comparison", title=f"Runtime comparison: {', '.join(labels)}",
            summary="; ".join(str(x) for x in (rc_clean.get("sections", {}).get("evidence") or ())) or ", ".join(labels),
            confidence="low" if is_insuff else "high", uncertainty=tuple(unc_rc),
            payload={"labels": labels, "missing_event_reasons": mer, "refs": [{"file": f, "symbol": s, "lineno": ln, "text": txt} for f, s, ln, txt in refs]},
        )
    )
