"""Evidence Correlation (Department F): unified, epistemic-tagged investigation reports."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Sequence

from tracelens.contracts import (
    CorrelatedFinding,
    CorrelatedReport,
    EpistemicStatus,
    EvidenceKind,
    EvidenceNode,
    MutantStatus,
    MutationResult,
    ReplayOutcome,
    SemanticVerdict,
    SourceChangeSet,
    VerdictStatus,
)
from tracelens.correlation.graph import (
    EvidenceGraph,
    _as_dict,
    _ev_id,
    _is_incomplete_runtime,
    _norm_file,
    _normalize_verdict_item,
    build_evidence_graph,
    build_timeline,
    redact_preserving_schema,
)
from tracelens.correlation.integrity import verify_evidence_integrity
from tracelens.correlation.root_cause import build_stage3_findings
from tracelens.mutation.runner import compute_mutation_score
from tracelens.security import RedactionPolicy, build_provenance, sha256_json


def _redact_replay_outcome(ro: ReplayOutcome, policy: RedactionPolicy) -> ReplayOutcome:
    return replace(
        ro,
        inputs=redact_preserving_schema(ro.inputs, policy),
        old_value_repr=policy.redact_text(ro.old_value_repr) if ro.old_value_repr is not None else None,
        new_value_repr=policy.redact_text(ro.new_value_repr) if ro.new_value_repr is not None else None,
        old_exception=policy.redact_text(ro.old_exception) if ro.old_exception is not None else None,
        new_exception=policy.redact_text(ro.new_exception) if ro.new_exception is not None else None,
        error=policy.redact_text(ro.error) if ro.error is not None else None,
    )


def _redact_verdict(v: SemanticVerdict, policy: RedactionPolicy) -> SemanticVerdict:
    return replace(
        v,
        expr_old=policy.redact_text(v.expr_old),
        expr_new=policy.redact_text(v.expr_new),
        reason=policy.redact_text(v.reason),
        solver_candidate=redact_preserving_schema(v.solver_candidate, policy) if v.solver_candidate is not None else None,
        verified_witness=redact_preserving_schema(v.verified_witness, policy) if v.verified_witness is not None else None,
        replay_outcome=_redact_replay_outcome(v.replay_outcome, policy) if v.replay_outcome is not None else None,
        domain_summary=policy.redact_text(v.domain_summary),
    )


def _redact_mutation_result(mr: MutationResult, policy: RedactionPolicy) -> MutationResult:
    clean_site = replace(mr.site, orig_src=policy.redact_text(mr.site.orig_src))
    return replace(
        mr,
        site=clean_site,
        mut_src_segment=policy.redact_text(mr.mut_src_segment),
        detail=policy.redact_text(mr.detail),
        explanation=policy.redact_text(mr.explanation),
        equivalent_reason=policy.redact_text(mr.equivalent_reason),
        semantic_verdict=_redact_verdict(mr.semantic_verdict, policy) if mr.semantic_verdict else None,
    )


def build_correlated_report(
    repo_root: str,
    source_change: SourceChangeSet | None = None,
    semantic_verdicts: Sequence[SemanticVerdict] | None = None,
    runtime_comparison: dict[str, Any] | None = None,
    mutation_results: Sequence[MutationResult] | None = None,
    historical_analysis: dict[str, Any] | None = None,
    *,
    source_graph: Any = None,
    impact_analysis: Any = None,
    runtime_records: Sequence[Any] | None = None,
    evolution_timelines: Sequence[Any] | None = None,
    bisect_result: Any = None,
    refactor_items: Sequence[Any] | None = None,
    semantic_metadata: Sequence[dict[str, Any]] | None = None,
    intent_assessments: Sequence[Any] | None = None,
    predictive_impact: Any = None,
    drift_report: Any = None,
    flakiness_report: Any = None,
    dependency_report: Any = None,
    propagation_reports: Sequence[Any] | None = None,
    root_cause_groups: Sequence[Any] | None = None,
    historical_validations: Sequence[Any] | None = None,
) -> CorrelatedReport:
    """Correlate outputs across Departments A–E into an integrity-hashed CorrelatedReport."""
    policy = RedactionPolicy()

    clean_runtime_cmp = redact_preserving_schema(runtime_comparison, policy) if runtime_comparison is not None else None
    clean_historical = redact_preserving_schema(historical_analysis, policy) if historical_analysis is not None else None
    clean_impact = redact_preserving_schema(_as_dict(impact_analysis), policy) if impact_analysis is not None else None
    clean_source_graph = redact_preserving_schema(_as_dict(source_graph), policy) if source_graph is not None else None
    clean_runtime_recs = (
        [redact_preserving_schema(_as_dict(r), policy) for r in runtime_records]
        if runtime_records is not None
        else None
    )
    clean_evolutions = (
        [redact_preserving_schema(_as_dict(tl), policy) for tl in evolution_timelines]
        if evolution_timelines is not None
        else None
    )
    clean_bisect = redact_preserving_schema(_as_dict(bisect_result), policy) if bisect_result is not None else None
    clean_intent = (
        [redact_preserving_schema(_as_dict(ia), policy) for ia in intent_assessments]
        if intent_assessments is not None
        else None
    )
    clean_predictive = (
        redact_preserving_schema(_as_dict(predictive_impact), policy)
        if predictive_impact is not None
        else None
    )
    clean_drift = (
        redact_preserving_schema(_as_dict(drift_report), policy)
        if drift_report is not None
        else None
    )
    clean_flakiness = (
        redact_preserving_schema(_as_dict(flakiness_report), policy)
        if flakiness_report is not None
        else None
    )
    clean_dependency = (
        redact_preserving_schema(_as_dict(dependency_report), policy)
        if dependency_report is not None
        else None
    )
    clean_muts = (
        [_redact_mutation_result(mr, policy) for mr in mutation_results]
        if mutation_results is not None
        else None
    )
    clean_propagation = (
        [redact_preserving_schema(p if isinstance(p, dict) else _as_dict(p), policy) for p in propagation_reports]
        if propagation_reports is not None
        else None
    )
    clean_root_groups = (
        [redact_preserving_schema(g if isinstance(g, dict) else _as_dict(g), policy) for g in root_cause_groups]
        if root_cause_groups is not None
        else None
    )
    clean_hist_vals = (
        [redact_preserving_schema(h if isinstance(h, dict) else _as_dict(h), policy) for h in historical_validations]
        if historical_validations is not None
        else None
    )

    graph = build_evidence_graph(
        source_change=source_change,
        source_graph=clean_source_graph,
        impact_analysis=clean_impact,
        semantic_verdicts=semantic_verdicts,
        semantic_metadata=semantic_metadata,
        runtime_records=clean_runtime_recs,
        runtime_comparison=clean_runtime_cmp,
        mutation_results=clean_muts,
        historical_analysis=clean_historical,
        evolution_timelines=clean_evolutions,
        bisect_result=clean_bisect,
        refactor_items=refactor_items,
        intent_assessments=clean_intent,
        predictive_impact=clean_predictive,
        drift_report=clean_drift,
        flakiness_report=clean_flakiness,
        dependency_report=clean_dependency,
        propagation_reports=clean_propagation,
        root_cause_groups=clean_root_groups,
        historical_validations=clean_hist_vals,
    )

    # Index nodes and adjacency for related_evidence_ids
    node_by_id = {n.evidence_id: n for n in graph.nodes}
    adj: dict[str, list[str]] = {}
    for edge in graph.edges:
        adj.setdefault(edge.source_id, []).append(edge.target_id)
        adj.setdefault(edge.target_id, []).append(edge.source_id)

    def _related(eid: str | None) -> tuple[str, ...]:
        if not eid:
            return ()
        return tuple(dict.fromkeys(adj.get(eid, ())))

    findings: list[CorrelatedFinding] = []
    idx = 0

    def next_id(prefix: str) -> str:
        nonlocal idx
        idx += 1
        return f"{prefix}-{idx:04d}"

    # --- Department B findings ---
    meta_list = list(semantic_metadata or ())
    for s_idx, raw_v in enumerate(semantic_verdicts or ()):
        meta_item = meta_list[s_idx] if s_idx < len(meta_list) and isinstance(meta_list[s_idx], dict) else None
        vd, vf, vsym, vline, _ = _normalize_verdict_item(raw_v, meta_item)
        v_obj = raw_v if isinstance(raw_v, SemanticVerdict) else None
        clean_v = _redact_verdict(v_obj, policy) if v_obj is not None else None
        eid = str(
            vd.get("evidence_id")
            or _ev_id("B", {"idx": s_idx, "old": vd.get("expr_old"), "new": vd.get("expr_new"), "file": vf, "symbol": vsym, "lineno": vline})
        )
        node = node_by_id.get(eid)
        epi = node.epistemic_status if node else EpistemicStatus.SOLVER_DERIVED
        conf = node.confidence if node else "medium"
        unc = node.uncertainty if node else ()
        rel_ids = _related(eid)

        status_val = str(vd.get("status", ""))
        expr_old = policy.redact_text(str(vd.get("expr_old", "")))
        expr_new = policy.redact_text(str(vd.get("expr_new", "")))
        reason = policy.redact_text(str(vd.get("reason", "")))
        witness = redact_preserving_schema(vd.get("verified_witness"), policy)

        if status_val == VerdictStatus.DIFFERENT.value and witness is not None:
            findings.append(
                CorrelatedFinding(
                    finding_id=next_id("SEM"),
                    evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
                    title="Verified expression divergence",
                    summary=f"'{expr_old}' vs '{expr_new}' diverged on replay witness {witness}.",
                    file=vf,
                    lineno=vline,
                    semantic_verdict=clean_v,
                    evidence_id=eid,
                    epistemic_status=epi,
                    confidence=conf,
                    uncertainty_reasons=unc,
                    related_evidence_ids=rel_ids,
                )
            )
        elif status_val == VerdictStatus.EQUIVALENT.value:
            findings.append(
                CorrelatedFinding(
                    finding_id=next_id("SEM"),
                    evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
                    title="Proven expression equivalence",
                    summary=f"'{expr_old}' == '{expr_new}' ({reason}).",
                    file=vf,
                    lineno=vline,
                    semantic_verdict=clean_v,
                    evidence_id=eid,
                    epistemic_status=epi,
                    confidence=conf,
                    uncertainty_reasons=unc,
                    related_evidence_ids=rel_ids,
                )
            )
        elif status_val in (VerdictStatus.UNKNOWN.value, VerdictStatus.UNSUPPORTED.value):
            findings.append(
                CorrelatedFinding(
                    finding_id=next_id("SEM"),
                    evidence_kind=EvidenceKind.SOLVER_RESULT,
                    title=(
                        "Undecided expression comparison"
                        if status_val == VerdictStatus.UNKNOWN.value
                        else "Unsupported semantic construct"
                    ),
                    summary=f"'{expr_old}' vs '{expr_new}': {reason}",
                    file=vf,
                    lineno=vline,
                    semantic_verdict=clean_v,
                    evidence_id=eid,
                    epistemic_status=EpistemicStatus.UNKNOWN_UNSUPPORTED,
                    confidence="low",
                    uncertainty_reasons=unc or (reason,),
                    related_evidence_ids=rel_ids,
                )
            )

    # --- Department C findings ---
    if clean_runtime_cmp is not None:
        labels = [str(lb) for lb in (clean_runtime_cmp.get("labels") or ())]
        rc_id = _ev_id("C", {"kind": "runtime_comparison", "labels": labels})
        rc_node = node_by_id.get(rc_id)
        epi = rc_node.epistemic_status if rc_node else EpistemicStatus.CORRELATED
        conf = rc_node.confidence if rc_node else "medium"
        unc = rc_node.uncertainty if rc_node else ()
        findings.append(
            CorrelatedFinding(
                finding_id=next_id("RUN"),
                evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
                title=f"Runtime comparison: {', '.join(labels)}",
                summary="; ".join(str(x) for x in (clean_runtime_cmp.get("sections", {}).get("evidence") or ())),
                details=clean_runtime_cmp,
                evidence_id=rc_id,
                epistemic_status=epi,
                confidence=conf,
                uncertainty_reasons=unc,
                related_evidence_ids=_related(rc_id),
            )
        )
    elif clean_runtime_recs:
        for r_idx, rt_wrap in enumerate(clean_runtime_recs):
            rt = rt_wrap.get("runtime") if isinstance(rt_wrap.get("runtime"), dict) else rt_wrap
            run_id = str(rt.get("run_id") or f"run-{r_idx + 1}")
            rn_id = _ev_id("C", {"kind": "runtime_record", "run_id": run_id, "ts": rt.get("timestamp_utc", "")})
            rn = node_by_id.get(rn_id)
            inc, reasons = _is_incomplete_runtime(rt)
            findings.append(
                CorrelatedFinding(
                    finding_id=next_id("RUN"),
                    evidence_kind=EvidenceKind.VERIFIED_OBSERVATION if not inc else EvidenceKind.HYPOTHESIS,
                    title=f"Runtime trace {run_id}",
                    summary=(
                        f"entry={rt.get('entry', '?')}, exit={rt.get('exit_status')}, "
                        f"complete={rt.get('complete')}, truncated={rt.get('truncated')}"
                    ),
                    file=_norm_file(rt.get("entry")),
                    details={"run_id": run_id, "missing_event_reasons": reasons},
                    evidence_id=rn_id,
                    epistemic_status=rn.epistemic_status if rn else (EpistemicStatus.UNKNOWN_UNSUPPORTED if inc else EpistemicStatus.DIRECTLY_OBSERVED),
                    confidence=rn.confidence if rn else ("low" if inc else "high"),
                    uncertainty_reasons=rn.uncertainty if rn else tuple(reasons),
                    related_evidence_ids=_related(rn_id),
                )
            )

    # --- Department D findings ---
    mut_summary: dict[str, Any] = {}
    if clean_muts is not None:
        mut_summary = compute_mutation_score(clean_muts)
        for m_idx, clean_mr in enumerate(clean_muts):
            mf = _norm_file(clean_mr.site.file) or clean_mr.site.file
            mid = str(
                clean_mr.evidence_id
                or _ev_id(
                    "D",
                    {
                        "idx": m_idx,
                        "file": mf,
                        "lineno": clean_mr.site.lineno,
                        "kind": clean_mr.site.kind,
                        "mut": clean_mr.mut_src_segment,
                    },
                )
            )
            m_node = node_by_id.get(mid)
            rel_ids = _related(mid)
            if clean_mr.status == MutantStatus.SURVIVED:
                if clean_mr.semantic_verdict and clean_mr.semantic_verdict.status == VerdictStatus.EQUIVALENT:
                    findings.append(
                        CorrelatedFinding(
                            finding_id=next_id("MUT"),
                            evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
                            title="Surviving mutant proven equivalent",
                            summary=f"{clean_mr.site.file}:{clean_mr.site.lineno} '{clean_mr.site.orig_src}' -> '{clean_mr.mut_src_segment}'",
                            file=clean_mr.site.file,
                            lineno=clean_mr.site.lineno,
                            mutation_result=clean_mr,
                            evidence_id=mid,
                            epistemic_status=EpistemicStatus.SOLVER_DERIVED,
                            confidence="high",
                            uncertainty_reasons=m_node.uncertainty if m_node else (),
                            related_evidence_ids=rel_ids,
                        )
                    )
                elif clean_mr.semantic_verdict and clean_mr.semantic_verdict.status == VerdictStatus.DIFFERENT:
                    findings.append(
                        CorrelatedFinding(
                            finding_id=next_id("REC"),
                            evidence_kind=EvidenceKind.RECOMMENDATION,
                            title="Actionable test gap with verified counterexample",
                            summary=(
                                f"{clean_mr.site.file}:{clean_mr.site.lineno} mutant '{clean_mr.mut_src_segment}' survived; "
                                f"add test with witness {clean_mr.semantic_verdict.verified_witness}."
                            ),
                            file=clean_mr.site.file,
                            lineno=clean_mr.site.lineno,
                            mutation_result=clean_mr,
                            semantic_verdict=clean_mr.semantic_verdict,
                            evidence_id=mid,
                            epistemic_status=EpistemicStatus.RECOMMENDATION,
                            confidence="high",
                            uncertainty_reasons=m_node.uncertainty if m_node else (),
                            related_evidence_ids=rel_ids,
                        )
                    )
                else:
                    findings.append(
                        CorrelatedFinding(
                            finding_id=next_id("MUT"),
                            evidence_kind=EvidenceKind.HYPOTHESIS,
                            title="Surviving mutant (equivalence unverified)",
                            summary=(
                                f"{clean_mr.site.file}:{clean_mr.site.lineno} '{clean_mr.site.orig_src}' -> '{clean_mr.mut_src_segment}' "
                                "survived attributed tests; may be a test gap or an equivalent mutant."
                            ),
                            file=clean_mr.site.file,
                            lineno=clean_mr.site.lineno,
                            mutation_result=clean_mr,
                            evidence_id=mid,
                            epistemic_status=EpistemicStatus.HYPOTHESIS,
                            confidence="medium",
                            uncertainty_reasons=(
                                m_node.uncertainty
                                if m_node
                                else ("Surviving mutant without EQUIVALENT proof may be a test gap or an equivalent mutant.",)
                            ),
                            related_evidence_ids=rel_ids,
                        )
                    )
            elif clean_mr.status in (MutantStatus.CRASHED, MutantStatus.TIMEOUT):
                findings.append(
                    CorrelatedFinding(
                        finding_id=next_id("MUT"),
                        evidence_kind=EvidenceKind.SOLVER_RESULT,
                        title=f"Mutant {clean_mr.status.value} (not counted as assertion kill)",
                        summary=(
                            f"{clean_mr.site.file}:{clean_mr.site.lineno} '{clean_mr.site.orig_src}' -> "
                            f"'{clean_mr.mut_src_segment}': {clean_mr.detail}"
                        ),
                        file=clean_mr.site.file,
                        lineno=clean_mr.site.lineno,
                        mutation_result=clean_mr,
                        evidence_id=mid,
                        epistemic_status=EpistemicStatus.UNKNOWN_UNSUPPORTED,
                        confidence="low",
                        uncertainty_reasons=(clean_mr.detail or f"Mutant status {clean_mr.status.value}",),
                        related_evidence_ids=rel_ids,
                    )
                )

    # --- Department E findings ---
    if clean_historical is not None:
        head_meta = clean_historical.get("head_metadata") or {}
        head_sha = head_meta.get("sha")
        ed_index: dict[tuple[str | None, str | None], str] = {}
        for h_idx, ed in enumerate(clean_historical.get("expression_diffs", ()) or ()):
            hf = _norm_file(ed.get("file"))
            sha = (ed.get("commit_metadata") or {}).get("sha") or head_sha
            hid = _ev_id("E", {"kind": "history_diff", "idx": h_idx, "file": hf, "ctx": ed.get("context"), "sha": sha})
            ed_index[(hf, ed.get("context"))] = hid

        for rc in clean_historical.get("regression_candidates", ()):
            rf = _norm_file(rc.get("file"))
            hid = ed_index.get((rf, rc.get("context")))
            h_node = node_by_id.get(hid) if hid else None
            findings.append(
                CorrelatedFinding(
                    finding_id=next_id("HIST"),
                    evidence_kind=EvidenceKind.RECOMMENDATION,
                    title="Historical behavioural change candidate",
                    summary=(
                        f"{rc['file']}:{rc['lineno_new']} ({rc['context']}) changed semantics; "
                        f"witness={rc['verified_witness']}"
                    ),
                    file=rc["file"],
                    lineno=rc["lineno_new"],
                    details=rc,
                    evidence_id=hid,
                    epistemic_status=h_node.epistemic_status if h_node else EpistemicStatus.INDEPENDENTLY_VERIFIED,
                    confidence=h_node.confidence if h_node else "high",
                    uncertainty_reasons=h_node.uncertainty if h_node else (),
                    related_evidence_ids=_related(hid),
                )
            )

    findings.extend(
        build_stage3_findings(
            propagation_reports=clean_propagation,
            root_cause_groups=clean_root_groups,
            node_by_id=node_by_id,
            adj_fn=_related,
            next_id_fn=next_id,
            policy=policy,
        )
    )

    # --- Department F: Contradiction findings ---
    for c in graph.contradictions:
        findings.append(
            CorrelatedFinding(
                finding_id=next_id("CONTRA"),
                evidence_kind=EvidenceKind.HYPOTHESIS if c.severity != "error" else EvidenceKind.RECOMMENDATION,
                title=f"Cross-system contradiction ({c.category})",
                summary=c.summary,
                details=c.to_dict(),
                evidence_id=c.contradiction_id,
                epistemic_status=EpistemicStatus.CORRELATED,
                confidence="high",
                uncertainty_reasons=(f"Conflicting evidence across {len(c.evidence_ids)} provenance item(s).",),
                related_evidence_ids=c.evidence_ids,
            )
        )

    prov = build_provenance(
        repo_root,
        config_obj={
            "semantic_count": len(semantic_verdicts or ()),
            "mutation_count": len(mutation_results or ()),
        },
        input_obj={"fingerprint": source_change.fingerprint if source_change else ""},
    )
    graph_dict = redact_preserving_schema(graph.to_dict(), policy)
    contradictions_tuple = tuple(redact_preserving_schema(c.to_dict(), policy) for c in graph.contradictions)
    timeline_tuple = tuple(redact_preserving_schema(t.to_dict(), policy) for t in graph.timeline)

    summary_metrics: dict[str, Any] = redact_preserving_schema(
        {
            "total_findings": len(findings),
            "source_fingerprint": source_change.fingerprint if source_change else None,
            "mutation_summary": mut_summary or None,
            "graph_node_count": len(graph.nodes),
            "graph_edge_count": len(graph.edges),
            "contradiction_count": len(graph.contradictions),
            "timeline_count": len(graph.timeline),
            "epistemic_counts": graph_dict.get("summary", {}).get("epistemic_counts", {}),
            "predictive_impact_count": len(clean_predictive.get("symbol_scores") or ()) if clean_predictive else 0,
            "drift_alert_count": len(clean_drift.get("alerts") or ()) if clean_drift else 0,
            "flakiness_finding_count": (
                sum(1 for fl in (clean_flakiness.get("findings") or ()) if isinstance(fl, dict) and fl.get("flaky"))
                + len(clean_flakiness.get("static_hints") or ())
                if clean_flakiness
                else 0
            ),
            "dependency_risk_count": len(clean_dependency.get("findings") or ()) if clean_dependency else 0,
            "propagation_report_count": len(clean_propagation) if clean_propagation else 0,
            "demonstrated_caller_divergences": sum(
                1 for pr in (clean_propagation or ()) for ci in (pr.get("caller_impacts") or ())
                if isinstance(ci, dict) and ci.get("relationship") == "experimentally_demonstrated_divergence"
            ),
            "root_cause_group_count": len(clean_root_groups) if clean_root_groups else 0,
        }
    )
    limitations = (
        "Subprocess execution is not an OS security sandbox (isolation_only_not_security_sandbox).",
        "Surviving mutants without EQUIVALENT proof are hypotheses, not proven test defects.",
        "Static expression analysis covers only the declared pure Python subset and explicit domain bounds.",
        "Observed runtime traces reflect executed inputs only and cannot prove general program equivalence.",
    )

    prelim_report = CorrelatedReport(
        report_sha256="",
        provenance=prov,
        findings=tuple(findings),
        summary_metrics=summary_metrics,
        limitations=limitations,
        evidence_graph=graph_dict,
        contradictions=contradictions_tuple,
        timeline=timeline_tuple,
    )
    prelim_integrity = verify_evidence_integrity(prelim_report)
    ic_epi = (
        EpistemicStatus.INDEPENDENTLY_VERIFIED
        if prelim_integrity.valid
        else EpistemicStatus.CORRELATED
    )
    ic_id = _ev_id(
        "F",
        {
            "kind": "integrity_check",
            "valid": prelim_integrity.valid,
            "node_count": prelim_integrity.node_count,
            "edge_count": prelim_integrity.edge_count,
        },
    )
    if ic_id in node_by_id:
        ic_id = _ev_id(
            "F",
            {
                "kind": "integrity_check",
                "valid": prelim_integrity.valid,
                "node_count": prelim_integrity.node_count,
                "edge_count": prelim_integrity.edge_count,
                "salt": len(graph.nodes),
            },
        )
    ic_node = EvidenceNode(
        evidence_id=ic_id,
        department="F",
        epistemic_status=ic_epi,
        kind="integrity_check",
        title="Evidence integrity check",
        summary=(
            f"Integrity verified: {prelim_integrity.node_count + 1} nodes, "
            f"{prelim_integrity.edge_count} edges, 0 issues."
            if prelim_integrity.valid
            else f"Integrity check found {len(prelim_integrity.issues)} issue(s)."
        ),
        confidence="high",
        uncertainty=tuple(prelim_integrity.issues),
        payload=redact_preserving_schema(
            {
                "valid": prelim_integrity.valid,
                "node_count": prelim_integrity.node_count + 1,
                "edge_count": prelim_integrity.edge_count,
                "dangling_edges": list(prelim_integrity.dangling_edges),
                "unreferenced_findings": list(prelim_integrity.unreferenced_findings),
                "issues": list(prelim_integrity.issues),
            },
            policy,
        ),
    )
    full_nodes = (*graph.nodes, ic_node)
    full_timeline = build_timeline(
        full_nodes,
        source_change=source_change,
        runtime_records=clean_runtime_recs,
        historical_analysis=clean_historical,
        evolution_timelines=clean_evolutions,
        bisect_result=clean_bisect,
        contradictions=graph.contradictions,
    )
    full_graph = EvidenceGraph(
        nodes=full_nodes,
        edges=graph.edges,
        contradictions=graph.contradictions,
        timeline=full_timeline,
    )
    graph_dict = redact_preserving_schema(full_graph.to_dict(), policy)
    timeline_tuple = tuple(redact_preserving_schema(t.to_dict(), policy) for t in full_graph.timeline)
    summary_metrics["graph_node_count"] = len(full_graph.nodes)
    summary_metrics["timeline_count"] = len(full_graph.timeline)
    summary_metrics["epistemic_counts"] = graph_dict.get("summary", {}).get("epistemic_counts", {})

    final_check_report = CorrelatedReport(
        report_sha256="",
        provenance=prov,
        findings=tuple(findings),
        summary_metrics=summary_metrics,
        limitations=limitations,
        evidence_graph=graph_dict,
        contradictions=contradictions_tuple,
        timeline=timeline_tuple,
    )
    final_integrity = verify_evidence_integrity(final_check_report)
    summary_metrics["integrity_check"] = redact_preserving_schema(
        {
            "valid": final_integrity.valid,
            "node_count": final_integrity.node_count,
            "edge_count": final_integrity.edge_count,
            "dangling_edges": list(final_integrity.dangling_edges),
            "unreferenced_findings": list(final_integrity.unreferenced_findings),
            "issues": list(final_integrity.issues),
            "evidence_id": ic_id,
        },
        policy,
    )

    body_for_hash = {
        "provenance": prov.to_dict(),
        "findings": [f.to_dict() for f in findings],
        "summary_metrics": summary_metrics,
        "limitations": limitations,
        "evidence_graph": graph_dict,
        "contradictions": contradictions_tuple,
        "timeline": timeline_tuple,
    }
    return CorrelatedReport(
        report_sha256=sha256_json(body_for_hash),
        provenance=prov,
        findings=tuple(findings),
        summary_metrics=summary_metrics,
        limitations=limitations,
        evidence_graph=graph_dict,
        contradictions=contradictions_tuple,
        timeline=timeline_tuple,
    )
