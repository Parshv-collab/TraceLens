"""Evidence Integrity validator and provenance navigation (B1 & B5)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tracelens.contracts import (
    CorrelatedReport,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    InvestigationResult,
)


@dataclass(frozen=True)
class IntegrityCheckResult:
    """Outcome of verifying evidence graph and provenance integrity."""

    valid: bool
    node_count: int
    edge_count: int
    dangling_edges: tuple[str, ...] = ()
    unreferenced_findings: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()


def verify_evidence_integrity(
    target: InvestigationResult | CorrelatedReport,
) -> IntegrityCheckResult:
    """Verify that every derived finding and edge references valid supporting evidence."""
    if isinstance(target, InvestigationResult):
        nodes = target.nodes
        edges = target.edges
        findings = target.correlated_report.findings
    else:
        raw_nodes = target.evidence_graph.get("nodes", [])
        raw_edges = target.evidence_graph.get("edges", [])
        nodes = tuple(
            n if isinstance(n, EvidenceNode) else EvidenceNode(
                evidence_id=n["evidence_id"],
                department=n["department"],
                epistemic_status=EpistemicStatus(n["epistemic_status"]),
                kind=n["kind"],
                title=n["title"],
                summary=n["summary"],
            )
            for n in raw_nodes
        )
        edges = tuple(
            e if isinstance(e, EvidenceEdge) else EvidenceEdge(
                edge_id=e["edge_id"],
                source_id=e["source_id"],
                target_id=e["target_id"],
                relation=e["relation"],
                justification=e["justification"],
                evidence_refs=tuple(e.get("evidence_refs", ())),
            )
            for e in raw_edges
        )
        findings = target.findings

    node_ids = {n.evidence_id for n in nodes}
    dangling: list[str] = []
    issues: list[str] = []

    for edge in edges:
        if edge.source_id not in node_ids or edge.target_id not in node_ids:
            dangling.append(edge.edge_id)
            issues.append(f"Edge {edge.edge_id} references missing node ({edge.source_id} -> {edge.target_id}).")

    unref: list[str] = []
    for f in findings:
        if f.epistemic_status in (EpistemicStatus.CORRELATED, EpistemicStatus.INDEPENDENTLY_VERIFIED):
            if not f.related_evidence_ids and not f.evidence_id:
                unref.append(f.finding_id)
                issues.append(f"Derived finding {f.finding_id} lacks supporting evidence_id references.")

    return IntegrityCheckResult(
        valid=not dangling and not unref and not issues,
        node_count=len(nodes),
        edge_count=len(edges),
        dangling_edges=tuple(dangling),
        unreferenced_findings=tuple(unref),
        issues=tuple(issues),
    )


def trace_finding_provenance(
    nodes: tuple[EvidenceNode, ...] | list[dict[str, Any]],
    edges: tuple[EvidenceEdge, ...] | list[dict[str, Any]],
    start_evidence_id: str,
) -> dict[str, Any]:
    """Navigate upstream and downstream evidence nodes from start_evidence_id."""
    node_map: dict[str, dict[str, Any]] = {}
    for n in nodes:
        d = n.to_dict() if isinstance(n, EvidenceNode) else dict(n)
        node_map[d["evidence_id"]] = d

    edge_dicts = [e.to_dict() if isinstance(e, EvidenceEdge) else dict(e) for e in edges]
    upstream: list[str] = []
    downstream: list[str] = []

    # BFS upstream (targets -> sources) and downstream (sources -> targets)
    seen_up = {start_evidence_id}
    q_up = [start_evidence_id]
    while q_up:
        cur = q_up.pop(0)
        for e in edge_dicts:
            if e["target_id"] == cur and e["source_id"] not in seen_up:
                seen_up.add(e["source_id"])
                upstream.append(e["source_id"])
                q_up.append(e["source_id"])

    seen_down = {start_evidence_id}
    q_down = [start_evidence_id]
    while q_down:
        cur = q_down.pop(0)
        for e in edge_dicts:
            if e["source_id"] == cur and e["target_id"] not in seen_down:
                seen_down.add(e["target_id"])
                downstream.append(e["target_id"])
                q_down.append(e["target_id"])

    return {
        "root": node_map.get(start_evidence_id),
        "upstream_nodes": [node_map[nid] for nid in upstream if nid in node_map],
        "downstream_nodes": [node_map[nid] for nid in downstream if nid in node_map],
        "related_edges": [
            e for e in edge_dicts if e["source_id"] in (seen_up | seen_down) and e["target_id"] in (seen_up | seen_down)
        ],
    }
