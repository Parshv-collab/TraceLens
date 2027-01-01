"""Department F (Evidence Correlation, Stage 2 C1-C4, and Capsule Export) stage."""

from __future__ import annotations

import os
from typing import Any

from tracelens.capsule.capsule import export_capsule
from tracelens.contracts import INVESTIGATION_SCHEMA_VERSION, InvestigationResult, _dataclass_to_dict
from tracelens.correlation.correlator import build_correlated_report
from tracelens.correlation.graph import _norm_file, redact_preserving_schema
from tracelens.correlation.refactor import RefactorVerificationItem, verify_refactor
from tracelens.correlation.root_cause import build_root_cause_groups, enrich_group_evidence_ids
from tracelens.dependencies.analyzer import analyze_dependencies
from tracelens.drift.monitor import detect_behavioural_drift
from tracelens.flakiness.analyzer import analyze_flakiness
from tracelens.impact.scorer import compute_predictive_impact
from tracelens.intent.evaluator import evaluate_intent
from tracelens.investigation.classification import compute_classification_summary
from tracelens.investigation.models import nodes_edges_from_graph_dict
from tracelens.investigation.path_utils import validate_output_path
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.investigation.reproducer import build_cross_boundary_reproducers
from tracelens.security import sha256_json
from tracelens.source.git_scope import is_test_file


def _compute_tested_symbols(ctx: InvestigationContext) -> set[str] | None:
    if not ctx.line_map:
        return None
    tested: set[str] = set()
    for qn, sinfo in ctx.project_graph.symbols.items():
        if sinfo.kind in ("function", "method"):
            sf = _norm_file(sinfo.file) or sinfo.file
            if any(_norm_file(cf) == sf and sinfo.lineno <= cln <= sinfo.end_lineno for cf, cln in ctx.line_map):
                sym_short = qn.split(":", 1)[1] if ":" in qn else qn
                tested.add(f"{sf}:{sym_short}")
    return tested


def _run_c2_c3_c4(ctx: InvestigationContext) -> tuple[Any, dict[str, Any] | None, Any, dict[str, Any] | None, Any, dict[str, Any] | None]:
    drift_obj, drift_dict = None, None
    baseline_default_path = os.path.join(ctx.repo_real, ".tracelens", "baselines", "default.json")
    has_complete = any(not r.corrupt and not r.timed_out and not r.interrupted and r.complete for r in ctx.runtime_records)
    if ctx.check_drift or (os.path.isfile(baseline_default_path) and has_complete):
        drift_obj = detect_behavioural_drift(ctx.repo_real, baseline_label="default", runs=ctx.all_runs)
        drift_dict = redact_preserving_schema(drift_obj.to_dict(), ctx.redaction)

    flak_obj, flak_dict = None, None
    if ctx.run_flakiness or ctx.include_flakiness or ctx.run_mutation:
        flak_obj = analyze_flakiness(
            ctx.repo_real, tests_dir=ctx.rel_tests, runs=3, runner="auto",
            policy=ctx.effective_policy,
            static_only=not ctx.run_flakiness or ctx.read_only or not ctx.effective_policy.allow_execution,
        )
        flak_dict = redact_preserving_schema(flak_obj.to_dict(), ctx.redaction)

    dep_obj, dep_dict = None, None
    if ctx.include_dependencies:
        dep_obj = analyze_dependencies(
            ctx.repo_real,
            base_rev=ctx.base_rev if (ctx.is_git and ctx.base_rev != ctx.head_rev) else None,
            head_rev=ctx.head_rev if (ctx.is_git and ctx.base_rev != ctx.head_rev) else None,
            src=ctx.rel_src,
        )
        dep_dict = redact_preserving_schema(dep_obj.to_dict(), ctx.redaction)
    return drift_obj, drift_dict, flak_obj, flak_dict, dep_obj, dep_dict


def _build_metadata_dicts(
    ctx: InvestigationContext,
    correlated_report: Any,
    predictive_impact_obj: Any,
) -> dict[str, Any]:
    history_summary = redact_preserving_schema(
        {
            "base_rev": ctx.base_rev,
            "head_rev": ctx.head_rev,
            "commit_diff": ctx.hist,
            "evolution_timelines": [_dataclass_to_dict(tl) for tl in ctx.evolution_timelines],
            "bisect_results": [_dataclass_to_dict(br) for br in ctx.bisect_results],
        },
        ctx.redaction,
    )
    impact_dict = redact_preserving_schema(ctx.impact.to_dict(), ctx.redaction)
    impact_dict["predictive_impact"] = redact_preserving_schema(predictive_impact_obj.to_dict(), ctx.redaction)
    rt_comp = None
    if ctx.runtime_comparison is not None:
        rt_comp = correlated_report.summary_metrics.get("runtime_comparison") or redact_preserving_schema(
            ctx.runtime_comparison, ctx.redaction
        )
    return {
        "synth_dicts": tuple(redact_preserving_schema(_dataclass_to_dict(t), ctx.redaction) for t in ctx.synthesized_tests),
        "history_summary": history_summary,
        "source_graph_dict": redact_preserving_schema(ctx.project_graph.to_dict(), ctx.redaction),
        "impact_dict": impact_dict,
        "combined_limitations": tuple(
            dict.fromkeys([*correlated_report.limitations, *(ctx.redaction.redact_text(x) for x in ctx.extra_limitations)])
        ),
        "rt_comp": rt_comp,
    }


def _assemble_result(
    ctx: InvestigationContext,
    *,
    correlated_report: Any,
    classification_summary: dict[str, Any],
    intent_assessments_tuple: tuple[dict[str, Any], ...],
    predictive_impact_obj: Any,
    drift_dict: dict[str, Any] | None,
    flak_dict: dict[str, Any] | None,
    dep_dict: dict[str, Any] | None,
) -> InvestigationResult:
    nodes, edges, contradictions, timeline = nodes_edges_from_graph_dict(correlated_report.evidence_graph)
    meta = _build_metadata_dicts(ctx, correlated_report, predictive_impact_obj)
    inv_id = f"INV-{sha256_json({'repo': ctx.repo_real, 'base': ctx.base_rev, 'head': ctx.head_rev, 'findings': [f.to_dict() for f in correlated_report.findings], 'summary_metrics': correlated_report.summary_metrics, 'classifications': classification_summary, 'intent_assessments': intent_assessments_tuple})[:12]}"
    prop_dicts = tuple(redact_preserving_schema(p, ctx.redaction) for p in ctx.propagation_reports)
    raw_groups = tuple(redact_preserving_schema(g.to_dict() if hasattr(g, "to_dict") else g, ctx.redaction) for g in ctx.root_cause_groups)
    reproducers = build_cross_boundary_reproducers(
        semantic_verdicts=ctx.semantic_verdicts, impact_analysis=meta["impact_dict"], dependency_report=dep_dict,
        history_summary=meta["history_summary"], propagation_reports=prop_dicts, semantic_metadata=ctx.semantic_metadata,
        allow_execution=ctx.effective_policy.allow_execution, repo_root=ctx.repo_real,
        base_rev=ctx.base_rev if ctx.is_git else None, head_rev=ctx.head_rev if ctx.is_git else None,
    )
    return InvestigationResult(
        investigation_id=inv_id, report_sha256=correlated_report.report_sha256,
        provenance=correlated_report.provenance, correlated_report=correlated_report,
        source_graph=meta["source_graph_dict"], impact_analysis=meta["impact_dict"],
        semantic_verdicts=tuple(ctx.semantic_verdicts), runtime_records=tuple(ctx.runtime_records),
        runtime_comparison=meta["rt_comp"], mutation_results=tuple(ctx.mutation_results),
        mutation_summary=redact_preserving_schema(ctx.mutation_summary, ctx.redaction),
        synthesized_tests=meta["synth_dicts"], history_summary=meta["history_summary"],
        nodes=nodes, edges=edges, contradictions=contradictions, timeline=timeline,
        classification_summary=classification_summary, limitations=meta["combined_limitations"],
        intent_assessments=intent_assessments_tuple, drift_report=drift_dict,
        flakiness_report=flak_dict, dependency_report=dep_dict, reproducers=reproducers,
        propagation_reports=prop_dicts, root_cause_groups=enrich_group_evidence_ids(raw_groups, nodes),
        historical_validations=tuple(ctx.historical_validations),
        historical_discovery=ctx.historical_discovery,
        schema_version=INVESTIGATION_SCHEMA_VERSION,
    )


def _compute_intent_and_refactors(ctx: InvestigationContext) -> tuple[list[RefactorVerificationItem], tuple[dict[str, Any], ...]]:
    tested_symbols = _compute_tested_symbols(ctx)
    refactor_items: list[RefactorVerificationItem] = []
    if ctx.is_git and ctx.base_rev != ctx.head_rev:
        try:
            refactor_items = verify_refactor(
                ctx.repo_real, base_rev=ctx.base_rev, head_rev=ctx.head_rev, src=ctx.rel_src,
                use_mined_domains=bool(ctx.mined_domains), tested_symbols=tested_symbols,
                mutation_results=ctx.mutation_results or None, runtime_comparison=ctx.runtime_comparison,
            )
        except RuntimeError:
            refactor_items = []
    verdicts_for_intent = [
        (_norm_file(meta.get("file")), str(meta.get("symbol") or meta.get("context") or f"expr_{idx}"), v)
        for idx, v in enumerate(ctx.semantic_verdicts)
        for meta in [ctx.semantic_metadata[idx] if idx < len(ctx.semantic_metadata) else {}]
    ]
    intent_tuple = tuple(
        redact_preserving_schema(ia.to_dict(), ctx.redaction)
        for ia in evaluate_intent(ctx.active_contract, verdicts_for_intent)
    )
    return refactor_items, intent_tuple


def _build_classification_and_groups(
    ctx: InvestigationContext,
    intent_tuple: tuple[dict[str, Any], ...],
) -> dict[str, Any]:
    changed_tests_files = [p for p in (ctx.hist.get("all_changed_files", ()) if ctx.hist else ()) if is_test_file(p)]
    cls_summary = redact_preserving_schema(
        compute_classification_summary(
            semantic_verdicts=ctx.semantic_verdicts, semantic_metadata=ctx.semantic_metadata,
            mutation_results=ctx.mutation_results, runtime_records=ctx.current_runtime_records,
            runtime_comparison=ctx.runtime_comparison, line_map=ctx.line_map, imp_lines=ctx.imp_lines,
            baseline_tests_failed=ctx.baseline_tests_failed, changed_tests_files=changed_tests_files,
            impact=ctx.impact, project_graph=ctx.project_graph,
        ),
        ctx.redaction,
    )
    groups = build_root_cause_groups(
        propagation_reports=ctx.propagation_reports,
        classification_summary=cls_summary,
        intent_assessments=intent_tuple,
        policy=ctx.redaction,
    )
    ctx.root_cause_groups = [g.to_dict() for g in groups]
    return cls_summary


@register_stage("correlation_and_capsule", order=50)
def run_correlation_stage(ctx: InvestigationContext) -> None:
    """Execute Department F: correlation, C1-C4, Stage 3 grouping, and Capsule Export."""
    refactor_items, intent_tuple = _compute_intent_and_refactors(ctx)
    pred_impact = compute_predictive_impact(
        ctx.repo_real, base_rev=ctx.base_rev, head_rev=ctx.head_rev, src=ctx.rel_src,
        source_change=ctx.source_change, project_graph=ctx.project_graph, tree_diff=ctx.tree_diff,
        impact=ctx.impact, runtime_records=ctx.runtime_records, mutation_results=ctx.mutation_results,
        semantic_verdicts=ctx.semantic_verdicts, semantic_metadata=ctx.semantic_metadata, max_commits=ctx.max_commits,
    )
    drift_obj, drift_dict, flak_obj, flak_dict, dep_obj, dep_dict = _run_c2_c3_c4(ctx)
    classification_summary = _build_classification_and_groups(ctx, intent_tuple)
    correlated_report = build_correlated_report(
        ctx.repo_real, source_change=ctx.source_change, semantic_verdicts=ctx.semantic_verdicts or None,
        semantic_metadata=ctx.semantic_metadata or None, runtime_comparison=ctx.runtime_comparison,
        mutation_results=ctx.mutation_results if ctx.run_mutation and not ctx.baseline_tests_failed else None,
        historical_analysis=ctx.hist, source_graph=ctx.project_graph, impact_analysis=ctx.impact,
        runtime_records=ctx.runtime_records or None, evolution_timelines=ctx.evolution_timelines or None,
        bisect_result=ctx.bisect_results[0] if ctx.bisect_results else None, refactor_items=refactor_items or None,
        intent_assessments=intent_tuple or None, predictive_impact=pred_impact,
        drift_report=drift_obj, flakiness_report=flak_obj, dependency_report=dep_obj,
        propagation_reports=ctx.propagation_reports or None, root_cause_groups=ctx.root_cause_groups or None,
        historical_validations=ctx.historical_validations or None,
    )
    ctx.result = _assemble_result(
        ctx, correlated_report=correlated_report, classification_summary=classification_summary,
        intent_assessments_tuple=intent_tuple, predictive_impact_obj=pred_impact,
        drift_dict=drift_dict, flak_dict=flak_dict, dep_dict=dep_dict,
    )
    if ctx.validated_capsule_out is not None:
        export_capsule(ctx.result, validate_output_path(ctx.validated_capsule_out), base_rev=ctx.base_rev, head_rev=ctx.head_rev, source_diffs=ctx.tree_diff)
