"""Data models and mutable build context for EvidenceGraph construction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from tracelens.contracts import (
    Contradiction,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    MutationResult,
    SourceChangeSet,
    TimelineEntry,
)
from tracelens.correlation.graph_utils import _edge_id
from tracelens.security import RedactionPolicy


@dataclass(frozen=True)
class EvidenceGraph:
    """Typed, provenance-linked cross-department evidence graph."""

    nodes: tuple[EvidenceNode, ...]
    edges: tuple[EvidenceEdge, ...]
    contradictions: tuple[Contradiction, ...]
    timeline: tuple[TimelineEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes],
            "edges": [e.to_dict() for e in self.edges],
            "contradictions": [c.to_dict() for c in self.contradictions],
            "timeline": [t.to_dict() for t in self.timeline],
            "summary": {
                "node_count": len(self.nodes),
                "edge_count": len(self.edges),
                "contradiction_count": len(self.contradictions),
                "timeline_count": len(self.timeline),
                "departments": sorted({n.department for n in self.nodes}),
                "epistemic_counts": {
                    s.value: sum(1 for n in self.nodes if n.epistemic_status == s)
                    for s in EpistemicStatus
                },
            },
        }


@dataclass
class GraphBuildContext:
    """Mutable shared state passed across registered CorrelationPass steps."""

    policy: RedactionPolicy = field(default_factory=RedactionPolicy)
    source_change: SourceChangeSet | None = None
    source_graph: Any = None
    impact_analysis: Any = None
    semantic_verdicts: Sequence[Any] | None = None
    semantic_metadata: Sequence[dict[str, Any]] | None = None
    runtime_records: Sequence[Any] | None = None
    runtime_comparison: dict[str, Any] | None = None
    mutation_results: Sequence[MutationResult] | None = None
    historical_analysis: dict[str, Any] | None = None
    evolution_timelines: Sequence[Any] | None = None
    bisect_result: Any = None
    refactor_items: Sequence[Any] | None = None
    intent_assessments: Sequence[Any] | None = None
    predictive_impact: Any = None
    drift_report: Any = None
    flakiness_report: Any = None
    dependency_report: Any = None
    propagation_reports: Sequence[Any] | None = None
    root_cause_groups: Sequence[Any] | None = None
    historical_validations: Sequence[Any] | None = None

    nodes: list[EvidenceNode] = field(default_factory=list)
    node_ids_seen: set[str] = field(default_factory=set)
    edges: list[EvidenceEdge] = field(default_factory=list)
    edge_ids_seen: set[str] = field(default_factory=set)

    source_file_nodes: dict[str, EvidenceNode] = field(default_factory=dict)
    source_span_nodes: list[EvidenceNode] = field(default_factory=list)
    source_symbol_nodes: dict[str, EvidenceNode] = field(default_factory=dict)
    impact_node: EvidenceNode | None = None
    semantic_nodes: list[EvidenceNode] = field(default_factory=list)
    runtime_record_nodes: list[EvidenceNode] = field(default_factory=list)
    runtime_cmp_node: EvidenceNode | None = None
    mutation_nodes: list[EvidenceNode] = field(default_factory=list)
    history_nodes: list[EvidenceNode] = field(default_factory=list)
    refactor_nodes: list[EvidenceNode] = field(default_factory=list)

    def add_node(self, node: EvidenceNode) -> EvidenceNode:
        """Add node idempotently by evidence_id."""
        if node.evidence_id in self.node_ids_seen:
            for existing in self.nodes:
                if existing.evidence_id == node.evidence_id:
                    return existing
        self.node_ids_seen.add(node.evidence_id)
        self.nodes.append(node)
        return node

    def add_edge(
        self, src_id: str, dst_id: str, relation: str, justification: str, refs: Sequence[str],
    ) -> None:
        """Add a provenance-justified edge between two existing nodes."""
        if src_id == dst_id or src_id not in self.node_ids_seen or dst_id not in self.node_ids_seen:
            return
        ref_t = tuple(dict.fromkeys(str(r) for r in refs if r))
        eid = _edge_id(src_id, dst_id, relation, ref_t)
        if eid in self.edge_ids_seen:
            return
        self.edge_ids_seen.add(eid)
        clean_just = self.policy.redact_text(justification).strip() or f"{relation}: {src_id} -> {dst_id}"
        self.edges.append(
            EvidenceEdge(edge_id=eid, source_id=src_id, target_id=dst_id, relation=relation, justification=clean_just, evidence_refs=ref_t)
        )
