"""Versioned, immutable data contracts for TraceLens subsystem boundaries."""

from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from typing import Any

SCHEMA_VERSION = "1.0.0"
PLATFORM_VERSION = "0.1.0"
INVESTIGATION_SCHEMA_VERSION = "2.0.0"


def _serialize_value(obj: Any) -> Any:
    """Recursively convert dataclasses, Enums, tuples, and sets into JSON-serializable structures."""
    if isinstance(obj, Enum):
        return obj.value
    if is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: _serialize_value(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, dict):
        return {str(k): _serialize_value(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_serialize_value(item) for item in obj]
    if isinstance(obj, (set, frozenset)):
        return [_serialize_value(item) for item in sorted(obj, key=str)]
    return obj


def _dataclass_to_dict(instance: Any) -> dict[str, Any]:
    return {f.name: _serialize_value(getattr(instance, f.name)) for f in fields(instance)}


class VerdictStatus(str, Enum):
    """Explicit semantic analysis verdict categories."""

    EQUIVALENT = "EQUIVALENT"
    DIFFERENT = "DIFFERENT"
    UNKNOWN = "UNKNOWN"
    UNSUPPORTED = "UNSUPPORTED"
    ERROR = "ERROR"


class MutantStatus(str, Enum):
    """Explicit mutation testing classification categories."""

    KILLED = "killed"
    SURVIVED = "survived"
    CRASHED = "crashed"
    TIMEOUT = "timeout"
    UNCOVERED = "uncovered"
    UNSUPPORTED = "unsupported"
    EQUIVALENT = "equivalent"


class EvidenceKind(str, Enum):
    """Epistemic status of a finding in correlated reports."""

    VERIFIED_OBSERVATION = "VERIFIED_OBSERVATION"
    SOLVER_RESULT = "SOLVER_RESULT"
    HYPOTHESIS = "HYPOTHESIS"
    RECOMMENDATION = "RECOMMENDATION"


class EpistemicStatus(str, Enum):
    """7-way epistemic status classification for evidence nodes and findings."""

    DIRECTLY_OBSERVED = "directly_observed"
    SOLVER_DERIVED = "solver_derived"
    INDEPENDENTLY_VERIFIED = "independently_verified"
    CORRELATED = "correlated"
    HYPOTHESIS = "hypothesis"
    RECOMMENDATION = "recommendation"
    UNKNOWN_UNSUPPORTED = "unknown_unsupported"


class IntentClassification(str, Enum):
    """Intent-aware regression classification categories (B2)."""

    INTENDED_CHANGE = "INTENDED_CHANGE"
    POTENTIAL_UNINTENDED_REGRESSION = "POTENTIAL_UNINTENDED_REGRESSION"
    REQUIREMENT_CONFLICT = "REQUIREMENT_CONFLICT"
    DIFFERENT_INTENT_UNKNOWN = "DIFFERENT_INTENT_UNKNOWN"
    INCONCLUSIVE = "INCONCLUSIVE"


CAPSULE_SCHEMA_VERSION = "1.0.0"


@dataclass(frozen=True)
class ProvenanceManifest:
    """Integrity and provenance metadata attached to snapshots and reports."""

    schema_version: str
    platform_version: str
    timestamp_utc: str
    python_version: str
    platform: str
    repo_root: str
    git_revision: str | None
    config_sha256: str
    input_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class AstSpan:
    """Immutable AST node location and structural signature."""

    file: str
    kind: str
    name: str
    lineno: int
    col_offset: int
    end_lineno: int
    end_col_offset: int
    signature: str
    source_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class FileChangeSummary:
    """Source and AST summary for one discovered or changed file."""

    rel_path: str
    sha256: str
    changed_lines: tuple[int, ...] = ()
    spans: tuple[AstSpan, ...] = ()
    syntax_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class SourceChangeSet:
    """Output of Area A (Source and Change Intelligence)."""

    repo_root: str
    fingerprint: str
    base_rev: str | None = None
    head_rev: str | None = None
    files: tuple[FileChangeSummary, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class DomainAssumption:
    """Declared type and domain assumptions for a semantic query."""

    var_types: dict[str, str] = field(default_factory=dict)
    int_bounds: tuple[int, int] | None = None
    modelled_domain: str = "int_bool_none"
    allow_str_container: bool = False
    max_loop_iterations: int = 8
    allow_exceptions: bool = True
    str_max_len: int = 32
    container_max_len: int = 16
    bounded_exhaustive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class ReplayOutcome:
    """Result of independent Python execution replay for a candidate input."""

    inputs: dict[str, Any]
    old_value_repr: str | None = None
    new_value_repr: str | None = None
    old_exception: str | None = None
    new_exception: str | None = None
    diverged: bool = False
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class SemanticVerdict:
    """Output of Area B (Precision Semantic Engine)."""

    expr_old: str
    expr_new: str
    status: VerdictStatus
    reason: str
    assumptions: DomainAssumption = field(default_factory=DomainAssumption)
    solver_backend: str = "none"
    solver_candidate: dict[str, Any] | None = None
    verified_witness: dict[str, Any] | None = None
    replay_outcome: ReplayOutcome | None = None
    normalized_old: str | None = None
    normalized_new: str | None = None
    schema_version: str = SCHEMA_VERSION
    domain_summary: str = ""
    path_count: int = 0
    exceptions_modelled: bool = False
    evidence_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = _dataclass_to_dict(self)
        d["status"] = self.status.value
        return d


@dataclass(frozen=True)
class ExecutionRecord:
    """Output of Area C (Runtime Intelligence)."""

    run_id: str
    timestamp_utc: str
    entry: str
    mode: str
    fingerprint: str
    exit_status: int
    complete: bool
    truncated: bool
    timed_out: bool
    interrupted: bool
    stdout_sha256: str | None
    stderr_sha256: str | None
    inputs: dict[str, Any]
    functions_executed: tuple[tuple[str, str], ...] = ()
    call_edges: tuple[tuple[tuple[str, str], tuple[str, str]], ...] = ()
    var_snapshots: tuple[dict[str, Any], ...] = ()
    exceptions: tuple[dict[str, Any], ...] = ()
    provenance: ProvenanceManifest | None = None
    corrupt: bool = False
    schema_version: str = SCHEMA_VERSION
    duration_ms: float | None = None
    peak_memory_kb: int | None = None
    threads_observed: int = 1
    missing_event_reasons: tuple[str, ...] = ()
    state_transitions: tuple[dict[str, Any], ...] = ()
    type_observations: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class MutationSite:
    """Immutable descriptor of a mutable AST site."""

    file: str
    idx: int
    kind: str
    arg: int | None
    lineno: int
    end_lineno: int
    orig_src: str

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class MutationResult:
    """Output of Area D (Mutation Intelligence) for a single mutant."""

    site: MutationSite
    mut_src_segment: str
    status: MutantStatus
    attributed_tests: tuple[str, ...] | str
    detail: str = ""
    semantic_verdict: SemanticVerdict | None = None
    explanation: str = ""
    equivalent_reason: str = ""
    duration_ms: float | None = None
    evidence_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = _dataclass_to_dict(self)
        d["status"] = self.status.value
        return d


@dataclass(frozen=True)
class CorrelatedFinding:
    """Single evidence-linked finding in a unified investigation report."""

    finding_id: str
    evidence_kind: EvidenceKind
    title: str
    summary: str
    file: str | None = None
    lineno: int | None = None
    semantic_verdict: SemanticVerdict | None = None
    mutation_result: MutationResult | None = None
    details: dict[str, Any] = field(default_factory=dict)
    evidence_id: str | None = None
    epistemic_status: EpistemicStatus | None = None
    confidence: str = "medium"
    uncertainty_reasons: tuple[str, ...] = ()
    related_evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = _dataclass_to_dict(self)
        d["evidence_kind"] = self.evidence_kind.value
        d["epistemic_status"] = self.epistemic_status.value if self.epistemic_status is not None else None
        return d


@dataclass(frozen=True)
class CorrelatedReport:
    """Top-level unified investigation report (Area F)."""

    report_sha256: str
    provenance: ProvenanceManifest
    findings: tuple[CorrelatedFinding, ...] = ()
    summary_metrics: dict[str, Any] = field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION
    evidence_graph: dict[str, Any] = field(default_factory=dict)
    contradictions: tuple[dict[str, Any], ...] = ()
    timeline: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class EvidenceNode:
    """Typed provenance-graph node representing a piece of subsystem evidence."""

    evidence_id: str
    department: str
    epistemic_status: EpistemicStatus
    kind: str
    title: str
    summary: str
    file: str | None = None
    lineno: int | None = None
    symbol: str | None = None
    commit: str | None = None
    confidence: str = "medium"
    uncertainty: tuple[str, ...] = ()
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = _dataclass_to_dict(self)
        d["epistemic_status"] = self.epistemic_status.value
        return d


@dataclass(frozen=True)
class EvidenceEdge:
    """Directed provenance-graph edge linking two EvidenceNodes with justification."""

    edge_id: str
    source_id: str
    target_id: str
    relation: str
    justification: str
    evidence_refs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class Contradiction:
    """Detected contradiction across subsystem evidence."""

    contradiction_id: str
    evidence_ids: tuple[str, ...]
    category: str
    summary: str
    severity: str = "warning"

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class TimelineEntry:
    """Ordered entry in a cross-system behavioural investigation timeline."""

    seq: int
    timestamp_utc: str | None
    commit: str | None
    department: str
    event_type: str
    summary: str
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class InvestigationResult:
    """Top-level integrated investigation output across Departments A–F."""

    investigation_id: str
    report_sha256: str
    provenance: ProvenanceManifest
    correlated_report: CorrelatedReport
    source_graph: dict[str, Any] = field(default_factory=dict)
    impact_analysis: dict[str, Any] = field(default_factory=dict)
    semantic_verdicts: tuple[SemanticVerdict, ...] = ()
    runtime_records: tuple[ExecutionRecord, ...] = ()
    runtime_comparison: dict[str, Any] | None = None
    mutation_results: tuple[MutationResult, ...] = ()
    mutation_summary: dict[str, Any] = field(default_factory=dict)
    synthesized_tests: tuple[dict[str, Any], ...] = ()
    history_summary: dict[str, Any] = field(default_factory=dict)
    nodes: tuple[EvidenceNode, ...] = ()
    edges: tuple[EvidenceEdge, ...] = ()
    contradictions: tuple[Contradiction, ...] = ()
    timeline: tuple[TimelineEntry, ...] = ()
    classification_summary: dict[str, Any] = field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    intent_assessments: tuple[dict[str, Any], ...] = ()
    schema_version: str = INVESTIGATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class IntentRequirement:
    """One requirement or acceptance criterion in a Change-Intent Contract."""

    req_id: str
    description: str
    target_file: str | None = None
    target_symbol: str | None = None
    expected_change: bool | None = None
    postcondition_expr: str | None = None
    expected_examples: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class ChangeIntentContract:
    """Optional developer-supplied Change-Intent Contract."""

    contract_id: str
    title: str
    source_doc: str = "inline"
    requirements: tuple[IntentRequirement, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class IntentAssessment:
    """Intent-aware classification for one symbol/verdict against a ChangeIntentContract."""

    symbol: str
    file: str | None
    semantic_status: str
    classification: IntentClassification
    explanation: str
    matched_req_ids: tuple[str, ...] = ()
    satisfied_checks: tuple[str, ...] = ()
    violated_checks: tuple[str, ...] = ()
    conflicts: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d = _dataclass_to_dict(self)
        d["classification"] = self.classification.value
        return d
