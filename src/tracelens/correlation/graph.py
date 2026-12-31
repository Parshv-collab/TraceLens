"""Cross-system evidence provenance graph, contradiction detection, and timeline facade (Department F)."""

from __future__ import annotations

from typing import Any, Sequence

import tracelens.correlation.pass_depts_abc  # noqa: F401
import tracelens.correlation.pass_depts_def  # noqa: F401
import tracelens.correlation.pass_edges  # noqa: F401
import tracelens.correlation.pass_stage2  # noqa: F401
import tracelens.correlation.pass_stage3  # noqa: F401
import tracelens.correlation.pass_stage5  # noqa: F401
from tracelens.contracts import MutationResult, SourceChangeSet
from tracelens.correlation.contradictions import detect_contradictions
from tracelens.correlation.graph_models import EvidenceGraph, GraphBuildContext
from tracelens.correlation.graph_utils import (
    _as_dict,
    _epistemic_for_semantic,
    _ev_id,
    _is_incomplete_runtime,
    _norm_file,
    _norm_symbol,
    _normalize_verdict_item,
    _parse_runtime_comparison_refs,
    _symbols_match,
    redact_preserving_schema,
)
from tracelens.correlation.registry import run_correlation_passes
from tracelens.correlation.timeline import build_timeline
from tracelens.security import RedactionPolicy

__all__ = [
    "EvidenceGraph",
    "_as_dict",
    "_epistemic_for_semantic",
    "_ev_id",
    "_is_incomplete_runtime",
    "_norm_file",
    "_norm_symbol",
    "_normalize_verdict_item",
    "_parse_runtime_comparison_refs",
    "_symbols_match",
    "build_evidence_graph",
    "build_timeline",
    "detect_contradictions",
    "redact_preserving_schema",
]


def _finalize_evidence_graph(ctx: GraphBuildContext) -> EvidenceGraph:
    run_correlation_passes(ctx)
    contradictions = detect_contradictions(
        ctx.nodes, ctx.edges, runtime_comparison=ctx.runtime_comparison, runtime_records=ctx.runtime_records,
        semantic_verdicts=ctx.semantic_verdicts, mutation_results=ctx.mutation_results,
        historical_analysis=ctx.historical_analysis, evolution_timelines=ctx.evolution_timelines,
        refactor_items=ctx.refactor_items,
    )
    for c in contradictions:
        if len(c.evidence_ids) >= 2:
            ctx.add_edge(c.evidence_ids[0], c.evidence_ids[1], "contradicts", c.summary, c.evidence_ids)
    timeline = build_timeline(
        ctx.nodes, source_change=ctx.source_change, runtime_records=ctx.runtime_records,
        historical_analysis=ctx.historical_analysis, evolution_timelines=ctx.evolution_timelines,
        bisect_result=ctx.bisect_result, contradictions=contradictions,
    )
    return EvidenceGraph(nodes=tuple(ctx.nodes), edges=tuple(ctx.edges), contradictions=contradictions, timeline=timeline)


def build_evidence_graph(
    *, source_change: SourceChangeSet | None = None, source_graph: Any = None, impact_analysis: Any = None,
    semantic_verdicts: Sequence[Any] | None = None, semantic_metadata: Sequence[dict[str, Any]] | None = None,
    runtime_records: Sequence[Any] | None = None, runtime_comparison: dict[str, Any] | None = None,
    mutation_results: Sequence[MutationResult] | None = None, historical_analysis: dict[str, Any] | None = None,
    evolution_timelines: Sequence[Any] | None = None, bisect_result: Any = None,
    refactor_items: Sequence[Any] | None = None, intent_assessments: Sequence[Any] | None = None,
    predictive_impact: Any = None, drift_report: Any = None, flakiness_report: Any = None,
    dependency_report: Any = None, propagation_reports: Sequence[Any] | None = None,
    root_cause_groups: Sequence[Any] | None = None, historical_validations: Sequence[Any] | None = None,
) -> EvidenceGraph:
    """Construct a typed, provenance-justified EvidenceGraph across Departments A–F."""
    ctx = GraphBuildContext(
        policy=RedactionPolicy(), source_change=source_change, source_graph=source_graph,
        impact_analysis=impact_analysis, semantic_verdicts=semantic_verdicts, semantic_metadata=semantic_metadata,
        runtime_records=runtime_records, runtime_comparison=runtime_comparison, mutation_results=mutation_results,
        historical_analysis=historical_analysis, evolution_timelines=evolution_timelines, bisect_result=bisect_result,
        refactor_items=refactor_items, intent_assessments=intent_assessments, predictive_impact=predictive_impact,
        drift_report=drift_report, flakiness_report=flakiness_report, dependency_report=dependency_report,
        propagation_reports=propagation_reports, root_cause_groups=root_cause_groups,
        historical_validations=historical_validations,
    )
    return _finalize_evidence_graph(ctx)
