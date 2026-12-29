"""Registered correlation passes for Intent Assessments and Stage 2 (C1-C4)."""

from __future__ import annotations

from tracelens.contracts import EpistemicStatus, EvidenceNode
from tracelens.correlation.graph_models import GraphBuildContext
from tracelens.correlation.graph_utils import (
    _as_dict,
    _ev_id,
    _norm_file,
    _norm_symbol,
    _symbols_match,
    redact_preserving_schema,
)
from tracelens.correlation.registry import register_correlation_pass


@register_correlation_pass("intent_assessments", order=80)
def run_intent_assessments_pass(ctx: GraphBuildContext) -> None:
    """Populate IntentAssessment nodes and Semantic -> IntentAssessment edges."""
    for raw_ia in ctx.intent_assessments or ():
        ia_d = _as_dict(raw_ia)
        if not ia_d:
            continue
        ia_file, ia_sym, ia_cls = _norm_file(ia_d.get("file")), ia_d.get("symbol"), str(ia_d.get("classification") or "INCONCLUSIVE")
        ia_sym_str, ia_expl = (str(ia_sym) if ia_sym is not None else None), str(ia_d.get("explanation") or "")
        ia_ev_ids = tuple(str(x) for x in (ia_d.get("evidence_ids") or ()) if x)
        if ia_cls in ("INTENDED_CHANGE", "POTENTIAL_UNINTENDED_REGRESSION"):
            ia_epi, ia_conf, ia_unc = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
        elif ia_cls == "REQUIREMENT_CONFLICT":
            ia_epi, ia_conf, ia_unc = EpistemicStatus.CORRELATED, "medium", (tuple(str(c) for c in (ia_d.get("conflicts") or ())) or ("Conflicting requirements matched symbol.",))
        else:
            ia_epi, ia_conf, ia_unc = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (ia_expl or f"Intent classification is {ia_cls}.",)
        ia_id = _ev_id("B", {"kind": "intent_assessment", "file": ia_file, "symbol": ia_sym_str, "classification": ia_cls})
        ia_node = ctx.add_node(
            EvidenceNode(
                evidence_id=ia_id, department="B", epistemic_status=ia_epi, kind="intent_assessment",
                title=f"Intent {ia_cls}" + (f" ({_norm_symbol(ia_sym_str)})" if ia_sym_str else ""),
                summary=ctx.policy.redact_text(ia_expl or f"{ia_file or '<unknown>'}:{ia_sym_str or '?'} -> {ia_cls}"),
                file=ia_file, symbol=ia_sym_str, confidence=ia_conf, uncertainty=ia_unc, payload=redact_preserving_schema(ia_d, ctx.policy),
            )
        )
        linked = False
        for ev_ref in ia_ev_ids:
            if ev_ref in ctx.node_ids_seen and any(sn.evidence_id == ev_ref for sn in ctx.semantic_nodes):
                ctx.add_edge(ev_ref, ia_node.evidence_id, "assesses", f"Semantic -> IntentAssessment: shared evidence_id {ev_ref}", (ev_ref, ia_node.evidence_id))
                linked = True
        if not linked and ia_sym_str:
            for sem_n in ctx.semantic_nodes:
                sem_file = _norm_file(sem_n.file)
                file_ok = (ia_file == sem_file) if (ia_file is not None or sem_file is not None) else True
                if file_ok and sem_n.symbol and _symbols_match(sem_n.symbol, ia_sym_str, allow_method_co_name=True):
                    ctx.add_edge(sem_n.evidence_id, ia_node.evidence_id, "assesses", f"Semantic -> IntentAssessment: normalized file+symbol ({ia_file or '<none>'}:{_norm_symbol(ia_sym_str)})", (sem_n.evidence_id, ia_node.evidence_id))


@register_correlation_pass("predictive_impact", order=82)
def run_predictive_impact_pass(ctx: GraphBuildContext) -> None:
    """Populate C1 Predictive Change-Impact nodes and prioritization edges."""
    if ctx.predictive_impact is None or not (pi_d := redact_preserving_schema(_as_dict(ctx.predictive_impact), ctx.policy)):
        return
    sym_scores = [s for s in (pi_d.get("symbol_scores") or ())[:20] if isinstance(s, dict)]
    if not sym_scores:
        pi_id = _ev_id("A", {"kind": "predictive_impact", "base": pi_d.get("base_rev"), "head": pi_d.get("head_rev"), "files": len(pi_d.get("file_scores") or ())})
        pi_node = ctx.add_node(
            EvidenceNode(
                evidence_id=pi_id, department="A", epistemic_status=EpistemicStatus.CORRELATED, kind="predictive_impact",
                title="Predictive impact summary", summary=ctx.policy.redact_text(f"Evaluated {len(pi_d.get('file_scores') or ())} file(s), 0 symbol scores"),
                confidence="medium", uncertainty=tuple(str(x) for x in (pi_d.get("limitations") or ())),
                payload={"file_scores": list(pi_d.get("file_scores") or ())[:10], "recommended_actions": list(pi_d.get("recommended_actions") or ())},
            )
        )
        if ctx.impact_node is not None:
            ctx.add_edge(pi_node.evidence_id, ctx.impact_node.evidence_id, "prioritizes", "PredictiveImpact -> ChangeImpact: summary prioritization", (pi_node.evidence_id, ctx.impact_node.evidence_id))
        return
    for s_idx, sym_s in enumerate(sym_scores):
        sf, ssym, sln, score, tier = _norm_file(sym_s.get("file")), sym_s.get("symbol"), sym_s.get("lineno"), sym_s.get("score", 0.0), str(sym_s.get("risk_tier") or "low")
        ssym_str = str(ssym) if ssym is not None else None
        pi_id = _ev_id("A", {"kind": "predictive_impact", "idx": s_idx, "file": sf, "symbol": ssym_str, "lineno": sln})
        pi_node = ctx.add_node(
            EvidenceNode(
                evidence_id=pi_id, department="A", epistemic_status=EpistemicStatus.CORRELATED, kind="predictive_impact",
                title=f"Predictive impact [{tier}]: {ssym_str or sf or 'symbol'}",
                summary=ctx.policy.redact_text(f"{sf or '?'}:{ssym_str or '?'} risk={score} ({tier})"),
                file=sf, lineno=int(sln) if isinstance(sln, int) else None, symbol=ssym_str, confidence="medium",
                uncertainty=("Predictive risk score correlates AST, graph, history, and optional runtime/mutation signals.",), payload=sym_s,
            )
        )
        if sf and ssym_str:
            for qn, sn in ctx.source_symbol_nodes.items():
                if _norm_file(sn.file) == sf and _symbols_match(qn, ssym_str):
                    ctx.add_edge(pi_node.evidence_id, sn.evidence_id, "prioritizes", f"PredictiveImpact -> Symbol: {sf}:{_norm_symbol(ssym_str)} score={score} ({tier})", (pi_node.evidence_id, sn.evidence_id))
        if ctx.impact_node is not None:
            ctx.add_edge(pi_node.evidence_id, ctx.impact_node.evidence_id, "prioritizes", f"PredictiveImpact -> ChangeImpact: prioritizes {sf or '?'}:{ssym_str or '?'} ({tier})", (pi_node.evidence_id, ctx.impact_node.evidence_id))


@register_correlation_pass("behavioural_drift", order=84)
def run_behavioural_drift_pass(ctx: GraphBuildContext) -> None:
    """Populate C2 Behavioural Drift nodes and drifts_from edges."""
    if ctx.drift_report is None or not (dr_d := redact_preserving_schema(_as_dict(ctx.drift_report), ctx.policy)):
        return
    alerts = [a for a in (dr_d.get("alerts") or ()) if isinstance(a, dict)]
    caveats = [str(c) for c in (dr_d.get("caveats") or ()) if c]
    runs_cmp, baseline_lbl = int(dr_d.get("runs_compared") or 0), str(dr_d.get("baseline_label") or "default")
    insufficient = runs_cmp < 1 or any("insufficient_complete_runs" in c or "missing_baseline" in c for c in caveats)
    dr_epi = EpistemicStatus.UNKNOWN_UNSUPPORTED if insufficient else EpistemicStatus.CORRELATED
    if not alerts:
        dn_id = _ev_id("C", {"kind": "drift_alert", "baseline": baseline_lbl, "runs_compared": runs_cmp, "prob": dr_d.get("regression_probability", 0.0)})
        dr_sum = "; ".join(caveats) if caveats else f"No drift detected across {runs_cmp} run(s) vs baseline '{baseline_lbl}'."
        dn = ctx.add_node(EvidenceNode(evidence_id=dn_id, department="C", epistemic_status=dr_epi, kind="drift_alert", title=f"Drift check ({baseline_lbl})", summary=ctx.policy.redact_text(dr_sum), confidence="low" if insufficient else "medium", uncertainty=tuple(caveats), payload={"baseline_label": baseline_lbl, "runs_compared": runs_cmp, "regression_probability": dr_d.get("regression_probability", 0.0), "caveats": caveats}))
        for rt_n in ctx.runtime_record_nodes:
            ctx.add_edge(dn.evidence_id, rt_n.evidence_id, "drifts_from", f"DriftCheck -> RuntimeRecord: compared against baseline '{baseline_lbl}'", (dn.evidence_id, rt_n.evidence_id))
        return
    for a_idx, al in enumerate(alerts):
        al_id, metric, sev = str(al.get("alert_id") or f"al-{a_idx}"), str(al.get("metric") or "drift"), str(al.get("severity") or "medium")
        dn_id = _ev_id("C", {"kind": "drift_alert", "alert_id": al_id, "metric": metric})
        dn = ctx.add_node(EvidenceNode(evidence_id=dn_id, department="C", epistemic_status=dr_epi, kind="drift_alert", title=f"Drift alert ({metric}, {sev})", summary=ctx.policy.redact_text(str(al.get("summary") or metric)), confidence="low" if insufficient else ("high" if sev in ("critical", "high") else "medium"), uncertainty=tuple(caveats), payload=al))
        for rt_n in ctx.runtime_record_nodes:
            ctx.add_edge(dn.evidence_id, rt_n.evidence_id, "drifts_from", f"DriftAlert -> RuntimeRecord: {metric} vs baseline '{baseline_lbl}'", (dn.evidence_id, rt_n.evidence_id))


@register_correlation_pass("flakiness", order=86)
def run_flakiness_pass(ctx: GraphBuildContext) -> None:
    """Populate C3 Flakiness and Nondeterminism nodes."""
    if ctx.flakiness_report is None or not (fl_d := redact_preserving_schema(_as_dict(ctx.flakiness_report), ctx.policy)):
        return
    for f_item in fl_d.get("findings") or ():
        if not isinstance(f_item, dict) or not f_item.get("flaky"):
            continue
        ff, nid_str = _norm_file(f_item.get("file")), str(f_item.get("nodeid") or "")
        fl_id = _ev_id("D", {"kind": "flakiness_finding", "mode": "observed", "nodeid": nid_str})
        fl_node = ctx.add_node(EvidenceNode(evidence_id=fl_id, department="D", epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED, kind="flakiness_finding", title=f"Flaky test: {nid_str}", summary=ctx.policy.redact_text(f"{nid_str}: pass={f_item.get('pass_count')}, fail={f_item.get('fail_count')}; causes={', '.join(f_item.get('root_causes') or ())}"), file=ff, symbol=nid_str or None, confidence="high", payload=f_item))
        if ff and ff in ctx.source_file_nodes:
            ctx.add_edge(fl_node.evidence_id, ctx.source_file_nodes[ff].evidence_id, "flakes_in", f"FlakinessFinding -> SourceFile: {nid_str} flipped in {ff}", (fl_node.evidence_id, ctx.source_file_nodes[ff].evidence_id))
    for h_idx, hint in enumerate((fl_d.get("static_hints") or ())[:30]):
        if not isinstance(hint, dict):
            continue
        hf, hln, hsym, hcat = _norm_file(hint.get("file")), hint.get("lineno"), hint.get("symbol"), str(hint.get("category") or "nondeterminism")
        hn_id = _ev_id("D", {"kind": "flakiness_finding", "mode": "static", "file": hf, "lineno": hln, "category": hcat, "idx": h_idx})
        hn_node = ctx.add_node(EvidenceNode(evidence_id=hn_id, department="D", epistemic_status=EpistemicStatus.HYPOTHESIS, kind="flakiness_finding", title=f"Nondeterminism hint ({hcat})", summary=ctx.policy.redact_text(f"{hf or '?'}:{hln or '?'} {hint.get('detail', '')}"), file=hf, lineno=int(hln) if isinstance(hln, int) else None, symbol=str(hsym) if hsym is not None else None, confidence="medium", uncertainty=("Static AST nondeterminism hint; runtime pass/fail flip not yet observed.",), payload=hint))
        if hf and hf in ctx.source_file_nodes:
            ctx.add_edge(hn_node.evidence_id, ctx.source_file_nodes[hf].evidence_id, "flakes_in", f"NondeterminismHint -> SourceFile: {hcat} at {hf}:{hln or '?'}", (hn_node.evidence_id, ctx.source_file_nodes[hf].evidence_id))


@register_correlation_pass("dependencies", order=88)
def run_dependencies_pass(ctx: GraphBuildContext) -> None:
    """Populate C4 Dependency Behaviour Intelligence nodes."""
    if ctx.dependency_report is None or not (dep_d := redact_preserving_schema(_as_dict(ctx.dependency_report), ctx.policy)):
        return
    for d_idx, df in enumerate(dep_d.get("findings") or ()):
        if not isinstance(df, dict):
            continue
        pkg, rkind = str(df.get("package") or "unknown"), str(df.get("risk_kind") or "risk")
        imp_files = [nf for x in (df.get("impacted_files") or ()) if (nf := _norm_file(str(x)))]
        imp_syms = [str(x) for x in (df.get("impacted_symbols") or ()) if x]
        is_direct = rkind in ("missing_dep", "unused_dep", "added_dep", "removed_dep_still_imported")
        dn_id = _ev_id("A", {"kind": "dependency_risk", "idx": d_idx, "package": pkg, "risk_kind": rkind})
        dn_node = ctx.add_node(
            EvidenceNode(
                evidence_id=dn_id, department="A",
                epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED if is_direct else EpistemicStatus.HYPOTHESIS,
                kind="dependency_risk", title=f"Dependency {rkind}: {pkg}",
                summary=ctx.policy.redact_text(str(df.get("summary") or f"{pkg}: {rkind}")),
                file=imp_files[0] if imp_files else None, symbol=imp_syms[0] if imp_syms else None,
                confidence="high" if is_direct else "medium",
                uncertainty=() if is_direct else ("Dependency behavioural/version risk requires test or runtime verification.",), payload=df,
            )
        )
        for imf in imp_files:
            if imf in ctx.source_file_nodes:
                ctx.add_edge(dn_node.evidence_id, ctx.source_file_nodes[imf].evidence_id, "depends_on", f"DependencyRisk -> SourceFile: {pkg} ({rkind}) referenced in {imf}", (dn_node.evidence_id, ctx.source_file_nodes[imf].evidence_id))
        for ims in imp_syms:
            for qn, sn in ctx.source_symbol_nodes.items():
                if qn == ims or (_symbols_match(qn, ims) and (not imp_files or _norm_file(sn.file) in imp_files)):
                    ctx.add_edge(dn_node.evidence_id, sn.evidence_id, "depends_on", f"DependencyRisk -> Symbol: {pkg} ({rkind}) impacts {qn}", (dn_node.evidence_id, sn.evidence_id))
