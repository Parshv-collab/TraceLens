"""Evidence Integrity validator and provenance navigation (B1 & B5)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from tracelens.contracts import (
    Contradiction,
    CorrelatedReport,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    InvestigationResult,
    TimelineEntry,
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


def _parse_epistemic(raw: Any, context: str, issues: list[str]) -> EpistemicStatus:
    if isinstance(raw, EpistemicStatus):
        return raw
    try:
        return EpistemicStatus(str(raw))
    except ValueError:
        issues.append(f"{context} has invalid epistemic_status: {raw!r}.")
        return EpistemicStatus.UNKNOWN_UNSUPPORTED


def verify_evidence_integrity(
    target: InvestigationResult | CorrelatedReport,
) -> IntegrityCheckResult:
    """Verify that every derived finding, edge, contradiction, and timeline entry references valid evidence."""
    issues: list[str] = []

    if isinstance(target, InvestigationResult):
        raw_nodes: Any = target.nodes
        raw_edges: Any = target.edges
        findings = target.correlated_report.findings
        raw_contradictions: Any = target.contradictions or target.correlated_report.contradictions
        raw_timeline: Any = target.timeline or target.correlated_report.timeline
    else:
        eg = target.evidence_graph if isinstance(target.evidence_graph, dict) else {}
        raw_nodes = eg.get("nodes", ())
        raw_edges = eg.get("edges", ())
        findings = target.findings
        eg_contras = eg.get("contradictions")
        raw_contradictions = eg_contras if eg_contras else target.contradictions
        eg_timeline = eg.get("timeline")
        raw_timeline = eg_timeline if eg_timeline else target.timeline

    nodes: list[EvidenceNode] = []
    node_ids: set[str] = set()
    req_node_keys = ("evidence_id", "department", "epistemic_status", "kind", "title", "summary")
    for idx, n in enumerate(raw_nodes or ()):
        if isinstance(n, EvidenceNode):
            node = n
        elif isinstance(n, dict):
            missing = [k for k in req_node_keys if k not in n]
            if missing:
                issues.append(f"Node[{idx}] missing required key(s): {', '.join(missing)}.")
                continue
            eid_str = str(n["evidence_id"])
            node = EvidenceNode(
                evidence_id=eid_str,
                department=str(n["department"]),
                epistemic_status=_parse_epistemic(n["epistemic_status"], f"Node {eid_str or idx}", issues),
                kind=str(n["kind"]),
                title=str(n["title"]),
                summary=str(n["summary"]),
            )
        else:
            issues.append(f"Node[{idx}] is not an EvidenceNode or dict.")
            continue

        if not node.evidence_id:
            issues.append(f"Node[{idx}] has empty evidence_id.")
        elif node.evidence_id in node_ids:
            issues.append(f"Duplicate EvidenceNode evidence_id: {node.evidence_id}.")
        else:
            node_ids.add(node.evidence_id)
        nodes.append(node)

    edges: list[EvidenceEdge] = []
    edge_ids: set[str] = set()
    req_edge_keys = ("edge_id", "source_id", "target_id", "relation", "justification")
    for idx, e in enumerate(raw_edges or ()):
        if isinstance(e, EvidenceEdge):
            edge = e
        elif isinstance(e, dict):
            missing = [k for k in req_edge_keys if k not in e]
            if missing:
                issues.append(f"Edge[{idx}] missing required key(s): {', '.join(missing)}.")
                continue
            refs_raw = e.get("evidence_refs", ())
            if refs_raw is None:
                refs_tuple: tuple[str, ...] = ()
            elif isinstance(refs_raw, (list, tuple)):
                refs_tuple = tuple(str(r) for r in refs_raw)
            else:
                issues.append(f"Edge {e['edge_id']} has non-sequence evidence_refs.")
                refs_tuple = ()
            edge = EvidenceEdge(
                edge_id=str(e["edge_id"]),
                source_id=str(e["source_id"]),
                target_id=str(e["target_id"]),
                relation=str(e["relation"]),
                justification=str(e["justification"]),
                evidence_refs=refs_tuple,
            )
        else:
            issues.append(f"Edge[{idx}] is not an EvidenceEdge or dict.")
            continue

        if not edge.edge_id:
            issues.append(f"Edge[{idx}] has empty edge_id.")
        elif edge.edge_id in edge_ids:
            issues.append(f"Duplicate EvidenceEdge edge_id: {edge.edge_id}.")
        else:
            edge_ids.add(edge.edge_id)
        edges.append(edge)

    contradiction_ids: set[str] = set()
    for idx, c in enumerate(raw_contradictions or ()):
        if isinstance(c, Contradiction):
            cid = c.contradiction_id
            c_eids = c.evidence_ids
        elif isinstance(c, dict):
            if "contradiction_id" not in c or "evidence_ids" not in c:
                issues.append(f"Contradiction[{idx}] missing required key(s) (contradiction_id, evidence_ids).")
                continue
            cid = str(c["contradiction_id"])
            raw_eids = c.get("evidence_ids")
            c_eids = tuple(str(x) for x in raw_eids) if isinstance(raw_eids, (list, tuple)) else ()
        else:
            issues.append(f"Contradiction[{idx}] is not a Contradiction or dict.")
            continue

        if not cid:
            issues.append(f"Contradiction[{idx}] has empty contradiction_id.")
        elif cid in contradiction_ids:
            issues.append(f"Duplicate Contradiction contradiction_id: {cid}.")
        else:
            contradiction_ids.add(cid)

        if not c_eids:
            issues.append(f"Contradiction {cid or idx} has empty evidence_ids.")
        for eid in c_eids:
            if eid not in node_ids:
                issues.append(f"Contradiction {cid or idx} references missing evidence node {eid}.")

    for idx, t in enumerate(raw_timeline or ()):
        if isinstance(t, TimelineEntry):
            seq = t.seq
            t_eids = t.evidence_ids
        elif isinstance(t, dict):
            if "seq" not in t or "event_type" not in t:
                issues.append(f"Timeline[{idx}] missing required key(s) (seq, event_type).")
                continue
            seq = t.get("seq", idx)
            raw_eids = t.get("evidence_ids", ())
            t_eids = tuple(str(x) for x in raw_eids) if isinstance(raw_eids, (list, tuple)) else ()
        else:
            issues.append(f"Timeline[{idx}] is not a TimelineEntry or dict.")
            continue

        for eid in t_eids:
            if eid not in node_ids:
                issues.append(f"Timeline entry seq={seq} references missing evidence node {eid}.")

    dangling: list[str] = []
    for edge in edges:
        if edge.source_id not in node_ids or edge.target_id not in node_ids:
            dangling.append(edge.edge_id)
            issues.append(f"Edge {edge.edge_id} references missing node ({edge.source_id} -> {edge.target_id}).")
        if not isinstance(edge.justification, str) or not edge.justification.strip():
            issues.append(f"Edge {edge.edge_id} has empty justification.")
        if edge.relation in ("contradicts", "assesses") and not edge.evidence_refs:
            issues.append(f"Edge {edge.edge_id} ({edge.relation}) requires non-empty evidence_refs.")
        for ref in edge.evidence_refs:
            if ref.startswith("EV-") and ref not in node_ids:
                issues.append(f"Edge {edge.edge_id} evidence_refs references missing node {ref}.")
            elif ref.startswith("CONTRA-") and ref not in contradiction_ids:
                issues.append(f"Edge {edge.edge_id} evidence_refs references missing contradiction {ref}.")

    valid_finding_ids = node_ids | contradiction_ids
    unref: list[str] = []
    for f in findings:
        finding_bad = False
        if f.epistemic_status in (EpistemicStatus.CORRELATED, EpistemicStatus.INDEPENDENTLY_VERIFIED):
            if not f.related_evidence_ids and not f.evidence_id:
                finding_bad = True
                issues.append(f"Derived finding {f.finding_id} lacks supporting evidence_id references.")
        if f.evidence_id:
            if f.evidence_id not in valid_finding_ids:
                finding_bad = True
                issues.append(f"Finding {f.finding_id} evidence_id {f.evidence_id} not found in nodes or contradictions.")
        for rid in f.related_evidence_ids:
            if rid not in node_ids:
                finding_bad = True
                issues.append(f"Finding {f.finding_id} related_evidence_ids references missing node {rid}.")
        if finding_bad:
            unref.append(f.finding_id)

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
    q_up: deque[str] = deque([start_evidence_id])
    while q_up:
        cur = q_up.popleft()
        for e in edge_dicts:
            if e["target_id"] == cur and e["source_id"] not in seen_up:
                seen_up.add(e["source_id"])
                upstream.append(e["source_id"])
                q_up.append(e["source_id"])

    seen_down = {start_evidence_id}
    q_down: deque[str] = deque([start_evidence_id])
    while q_down:
        cur = q_down.popleft()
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
