"""Data-model deserialization and path/text helpers for the investigation pipeline."""

from __future__ import annotations

import os
import pathlib
from typing import Any

from tracelens.contracts import (
    SCHEMA_VERSION,
    Contradiction,
    DomainAssumption,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceNode,
    InputOrigin,
    ReplayOutcome,
    SemanticVerdict,
    TimelineEntry,
    VerdictStatus,
)
from tracelens.correlation.graph import _norm_file


def domain_assumption_from_dict(raw: Any) -> DomainAssumption:
    """Reconstruct a DomainAssumption from a serialized dictionary."""
    if not isinstance(raw, dict):
        return DomainAssumption()
    bounds_raw = raw.get("int_bounds")
    int_bounds = (
        (int(bounds_raw[0]), int(bounds_raw[1]))
        if isinstance(bounds_raw, (list, tuple)) and len(bounds_raw) == 2
        else None
    )
    vt_raw = raw.get("var_types")
    var_types = {str(k): str(v) for k, v in vt_raw.items()} if isinstance(vt_raw, dict) else {}
    return DomainAssumption(
        var_types=var_types,
        int_bounds=int_bounds,
        modelled_domain=str(raw.get("modelled_domain", "int_bool_none")),
        allow_str_container=bool(raw.get("allow_str_container", False)),
        max_loop_iterations=int(raw.get("max_loop_iterations", 8)),
        allow_exceptions=bool(raw.get("allow_exceptions", True)),
        str_max_len=int(raw.get("str_max_len", 32)),
        container_max_len=int(raw.get("container_max_len", 16)),
        bounded_exhaustive=bool(raw.get("bounded_exhaustive", False)),
    )


def semantic_verdict_from_dict(raw: dict[str, Any]) -> SemanticVerdict:
    """Reconstruct a SemanticVerdict from a serialized dictionary."""
    st_raw = str(raw.get("status", VerdictStatus.UNKNOWN.value))
    try:
        status = VerdictStatus(st_raw)
    except ValueError:
        status = VerdictStatus.UNKNOWN

    ro_raw = raw.get("replay_outcome")
    replay_outcome: ReplayOutcome | None = None
    if isinstance(ro_raw, dict):
        replay_outcome = ReplayOutcome(
            inputs=dict(ro_raw.get("inputs") or {}),
            old_value_repr=ro_raw.get("old_value_repr"),
            new_value_repr=ro_raw.get("new_value_repr"),
            old_exception=ro_raw.get("old_exception"),
            new_exception=ro_raw.get("new_exception"),
            diverged=bool(ro_raw.get("diverged", False)),
            error=ro_raw.get("error"),
        )

    io_raw = raw.get("input_origin")
    try:
        input_origin = io_raw if isinstance(io_raw, InputOrigin) else (InputOrigin(str(io_raw)) if io_raw is not None else None)
    except ValueError:
        input_origin = None
    cv_raw = raw.get("contract_violated")
    return SemanticVerdict(
        expr_old=str(raw.get("expr_old", "")),
        expr_new=str(raw.get("expr_new", "")),
        status=status,
        reason=str(raw.get("reason", "")),
        assumptions=domain_assumption_from_dict(raw.get("assumptions")),
        solver_backend=str(raw.get("solver_backend", "none")),
        solver_candidate=raw.get("solver_candidate"),
        verified_witness=raw.get("verified_witness"),
        replay_outcome=replay_outcome,
        normalized_old=raw.get("normalized_old"),
        normalized_new=raw.get("normalized_new"),
        schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
        domain_summary=str(raw.get("domain_summary", "")),
        path_count=int(raw.get("path_count", 0) or 0),
        exceptions_modelled=bool(raw.get("exceptions_modelled", False)),
        evidence_id=raw.get("evidence_id"),
        input_origin=input_origin,
        analysis_tier=str(raw.get("analysis_tier", "tier1_static")),
        contract_violated=bool(cv_raw) if cv_raw is not None else None,
    )


def lookup_mined_domain(
    mined_domains: dict[str, DomainAssumption],
    rel_path: str,
    symbol: str | None,
) -> DomainAssumption | None:
    """Look up a runtime-mined DomainAssumption for a relative file and symbol."""
    if not symbol or not mined_domains:
        return None
    norm = _norm_file(rel_path) or rel_path
    bare = symbol.rsplit(".", 1)[-1]
    for key in (
        f"{rel_path}:{symbol}",
        f"{norm}:{symbol}",
        f"{rel_path}:{bare}",
        f"{norm}:{bare}",
    ):
        if key in mined_domains:
            return mined_domains[key]
    return None


def read_text_safe(path: str) -> str | None:
    """Read a UTF-8 file safely, returning None on OSError."""
    try:
        return pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def module_name_from_rel(rel_path: str, src_dir: str = ".") -> str:
    """Convert a relative Python file path to a dotted module name."""
    norm = rel_path.replace(os.sep, "/").lstrip("./")
    s_clean = src_dir.replace(os.sep, "/").strip("/")
    if s_clean and s_clean != "." and norm.startswith(s_clean + "/"):
        norm = norm[len(s_clean) + 1 :]
    elif norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith(".py"):
        norm = norm[:-3]
    if norm.endswith("/__init__"):
        norm = norm[:-9]
    return norm.replace("/", ".")


def _parse_evidence_node(n: dict[str, Any]) -> EvidenceNode:
    try:
        epi = EpistemicStatus(str(n.get("epistemic_status", EpistemicStatus.HYPOTHESIS.value)))
    except ValueError:
        epi = EpistemicStatus.HYPOTHESIS
    return EvidenceNode(
        evidence_id=str(n.get("evidence_id", "")),
        department=str(n.get("department", "F")),
        epistemic_status=epi,
        kind=str(n.get("kind", "")),
        title=str(n.get("title", "")),
        summary=str(n.get("summary", "")),
        file=n.get("file"),
        lineno=n.get("lineno"),
        symbol=n.get("symbol"),
        commit=n.get("commit"),
        confidence=str(n.get("confidence", "medium")),
        uncertainty=tuple(str(u) for u in (n.get("uncertainty") or ())),
        payload=dict(n.get("payload") or {}),
    )


def _parse_evidence_edge(e: dict[str, Any]) -> EvidenceEdge:
    return EvidenceEdge(
        edge_id=str(e.get("edge_id", "")),
        source_id=str(e.get("source_id", "")),
        target_id=str(e.get("target_id", "")),
        relation=str(e.get("relation", "")),
        justification=str(e.get("justification", "")),
        evidence_refs=tuple(str(r) for r in (e.get("evidence_refs") or ())),
    )


def _parse_contradiction(c: dict[str, Any]) -> Contradiction:
    return Contradiction(
        contradiction_id=str(c.get("contradiction_id", "")),
        evidence_ids=tuple(str(eid) for eid in (c.get("evidence_ids") or ())),
        category=str(c.get("category", "")),
        summary=str(c.get("summary", "")),
        severity=str(c.get("severity", "warning")),
    )


def _parse_timeline_entry(t: dict[str, Any]) -> TimelineEntry:
    return TimelineEntry(
        seq=int(t.get("seq", 0)),
        timestamp_utc=t.get("timestamp_utc"),
        commit=t.get("commit"),
        department=str(t.get("department", "F")),
        event_type=str(t.get("event_type", "")),
        summary=str(t.get("summary", "")),
        evidence_ids=tuple(str(eid) for eid in (t.get("evidence_ids") or ())),
    )


def nodes_edges_from_graph_dict(
    graph_dict: dict[str, Any],
) -> tuple[
    tuple[EvidenceNode, ...],
    tuple[EvidenceEdge, ...],
    tuple[Contradiction, ...],
    tuple[TimelineEntry, ...],
]:
    """Rehydrate typed EvidenceGraph tuples from a serialized graph dict."""
    nodes = tuple(_parse_evidence_node(n) for n in (graph_dict.get("nodes") or ()) if isinstance(n, dict))
    edges = tuple(_parse_evidence_edge(e) for e in (graph_dict.get("edges") or ()) if isinstance(e, dict))
    contradictions = tuple(
        _parse_contradiction(c) for c in (graph_dict.get("contradictions") or ()) if isinstance(c, dict)
    )
    timeline = tuple(
        _parse_timeline_entry(t) for t in (graph_dict.get("timeline") or ()) if isinstance(t, dict)
    )
    return nodes, edges, contradictions, timeline
