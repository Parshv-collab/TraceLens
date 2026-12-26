"""Evidence Correlation (Department F)."""

from tracelens.correlation.correlator import build_correlated_report
from tracelens.correlation.graph import (
    EvidenceGraph,
    build_evidence_graph,
    build_timeline,
    detect_contradictions,
)
from tracelens.correlation.integrity import (
    IntegrityCheckResult,
    trace_finding_provenance,
    verify_evidence_integrity,
)
from tracelens.correlation.refactor import RefactorVerificationItem, verify_refactor

__all__ = [
    "EvidenceGraph",
    "IntegrityCheckResult",
    "RefactorVerificationItem",
    "build_correlated_report",
    "build_evidence_graph",
    "build_timeline",
    "detect_contradictions",
    "trace_finding_provenance",
    "verify_evidence_integrity",
    "verify_refactor",
]
