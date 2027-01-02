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


class InputOrigin(str, Enum):
    """Provenance and authoritativeness of a generated or observed input."""

    EXPLICIT_CONTRACT = "explicit_contract"
    RUNTIME_OBSERVED = "runtime_observed"
    TYPE_ANNOTATION = "type_annotation"
    STATISTICALLY_INFERRED = "statistically_inferred"
    UNEXECUTABLE = "unexecutable"


class CallerRelationshipKind(str, Enum):
    """Distinguishes static refs, possible calls, actual calls, and causal divergence."""

    STATIC_REFERENCE = "static_reference"
    POSSIBLE_INVOCATION = "possible_invocation"
    ACTUAL_INVOCATION = "actual_invocation"
    DEMONSTRATED_DIVERGENCE = "experimentally_demonstrated_divergence"


class PropagationEpistemic(str, Enum):
    """Honest epistemic status for caller impact propagation."""

    PROVEN = "proven"
    EXPERIMENTALLY_OBSERVED = "experimentally_observed"
    INFERRED = "inferred"
    UNKNOWN = "unknown"
    UNSUPPORTED = "unsupported"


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
class DiscoveryBudget:
    """Deterministic resource and exploration caps for open-ended behavioural discovery (Phase D5)."""

    max_symbols: int = 32
    max_callables: int = 24
    max_inputs_per_callable: int = 48
    max_callers_per_root: int = 16
    max_hops: int = 4
    max_constructor_depth: int = 2
    z3_timeout_ms: int = 200
    repeat_runs: int = 3
    per_job_timeout_s: float = 10.0
    total_timeout_s: float = 120.0
    max_memory_mb: int = 256

    def __post_init__(self) -> None:
        if min(self.max_symbols, self.max_callables, self.max_inputs_per_callable, self.max_callers_per_root, self.max_hops, self.repeat_runs) < 1:
            raise ValueError("DiscoveryBudget counts and caps must be >= 1")
        if self.per_job_timeout_s <= 0 or self.total_timeout_s <= 0 or self.z3_timeout_ms < 1 or self.max_memory_mb < 32:
            raise ValueError("DiscoveryBudget timeouts/memory limits must be positive")

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


def discovery_budget_from_dict(data: DiscoveryBudget | dict[str, Any] | None) -> DiscoveryBudget:
    """Coerce a dict or DiscoveryBudget into a validated DiscoveryBudget instance."""
    if isinstance(data, DiscoveryBudget):
        return data
    if data is None:
        return DiscoveryBudget()
    if not isinstance(data, dict):
        raise ValueError("DiscoveryBudget must be a dict or DiscoveryBudget instance")
    valid = {
        k: data[k]
        for k in (
            "max_symbols", "max_callables", "max_inputs_per_callable", "max_callers_per_root",
            "max_hops", "max_constructor_depth", "z3_timeout_ms", "repeat_runs",
            "per_job_timeout_s", "total_timeout_s", "max_memory_mb",
        )
        if k in data and data[k] is not None
    }
    return DiscoveryBudget(**valid)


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
    input_origin: InputOrigin | None = None
    analysis_tier: str = "tier1_static"
    contract_violated: bool | None = None
    nondeterminism: dict[str, Any] | None = None
    additional_witnesses: tuple[dict[str, Any], ...] = ()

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
    drift_report: dict[str, Any] | None = None
    flakiness_report: dict[str, Any] | None = None
    dependency_report: dict[str, Any] | None = None
    reproducers: tuple[dict[str, Any], ...] = ()
    propagation_reports: tuple[dict[str, Any], ...] = ()
    root_cause_groups: tuple[dict[str, Any], ...] = ()
    historical_validations: tuple[dict[str, Any], ...] = ()
    historical_discovery: dict[str, Any] | None = None
    discovery_budget: dict[str, Any] | None = None
    schema_version: str = INVESTIGATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class ParamProvenance:
    """Justification source for one parameter in an inverted caller witness."""

    param: str
    source: str  # uniquely_determined | guard_constrained | runtime_seeded | declared_default
    value_repr: str
    is_unique: bool

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class CallerImpactRecord:
    """Propagated impact assessment for one upstream caller or symbol."""

    caller_symbol: str
    caller_file: str
    caller_lineno: int
    hop_distance: int
    call_path: tuple[str, ...]
    relationship: CallerRelationshipKind
    propagation_status: PropagationEpistemic
    unaffected_scope: str | None = None
    arg_mapping_summary: str = ""
    inversion_status: str = "not_attempted"
    tested_caller_input: dict[str, Any] | None = None
    input_origin: InputOrigin | None = None
    expected_outcome: str | None = None
    observed_outcome: str | None = None
    public_api_evidence: tuple[str, ...] = ()
    public_api_confidence: str = "none"
    uncertainty: str = ""
    param_provenance: tuple[ParamProvenance, ...] = ()
    inversion_diagnostics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class PropagationReport:
    """Causal propagation findings rooted at a single changed symbol."""

    root_symbol: str
    root_file: str
    root_lineno: int
    root_verdict_status: str
    verified_witness: dict[str, Any] | None = None
    caller_impacts: tuple[CallerImpactRecord, ...] = ()
    cycles_detected: tuple[tuple[str, ...], ...] = ()
    dynamic_boundaries: tuple[dict[str, str], ...] = ()
    limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class RootCauseGroup:
    """Coherent root-cause group uniting downstream callers and signals for one root change."""

    group_id: str
    root_symbol: str
    root_file: str
    root_lineno: int
    what_changed: str
    severity: str
    severity_reason: str
    regression_classification: str = "unclassified"
    affected_callers: tuple[dict[str, Any], ...] = ()
    affected_modules: tuple[str, ...] = ()
    public_apis_impacted: tuple[dict[str, Any], ...] = ()
    downstream_consequences: tuple[str, ...] = ()
    symptoms: tuple[dict[str, Any], ...] = ()
    evidence_ids: tuple[str, ...] = ()
    uncertainties: tuple[str, ...] = ()
    recommendation: str = ""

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


@dataclass(frozen=True)
class RiskFactor:
    """Weighted predictive risk factor contributing to a SymbolRiskScore (C1)."""

    name: str
    score: float
    weight: float
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class SymbolRiskScore:
    """Predictive change-impact risk score for a single symbol (C1)."""

    symbol: str
    file: str
    lineno: int
    score: float
    risk_tier: str
    factors: tuple[RiskFactor, ...]
    affected_tests: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class PredictiveImpactReport:
    """Output of C1 (Predictive Change-Impact Intelligence)."""

    repo_root: str
    base_rev: str
    head_rev: str
    file_scores: tuple[dict[str, Any], ...]
    symbol_scores: tuple[SymbolRiskScore, ...]
    recommended_actions: tuple[str, ...]
    limitations: tuple[str, ...]
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class DriftAlert:
    """Single behavioural drift alert detected against a baseline (C2)."""

    alert_id: str
    metric: str
    severity: str
    baseline_value: Any
    current_value: Any
    delta: Any
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class DriftReport:
    """Output of C2 (Behavioural Drift Monitoring)."""

    project_dir: str
    baseline_label: str
    runs_compared: int
    regression_probability: float
    alerts: tuple[DriftAlert, ...]
    domain_diffs: dict[str, Any]
    caveats: tuple[str, ...]
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class FlakyTestFinding:
    """Flakiness and nondeterminism finding for one test (C3)."""

    nodeid: str
    file: str | None
    pass_count: int
    fail_count: int
    flaky: bool
    duration_stddev_ms: float
    root_causes: tuple[str, ...]
    evidence: tuple[str, ...]
    quarantine_recommended: bool

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class FlakinessReport:
    """Output of C3 (Flaky-Test & Nondeterminism Intelligence)."""

    project_dir: str
    runs_executed: int
    static_only: bool
    findings: tuple[FlakyTestFinding, ...]
    static_hints: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class DependencySpec:
    """Declared dependency specification and installed version (C4)."""

    name: str
    spec: str
    source: str
    installed_version: str | None

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class DependencyRiskFinding:
    """Detected dependency change or behavioural risk (C4)."""

    package: str
    risk_kind: str
    severity: str
    summary: str
    old_spec: str | None = None
    new_spec: str | None = None
    impacted_files: tuple[str, ...] = ()
    impacted_symbols: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


@dataclass(frozen=True)
class DependencyReport:
    """Output of C4 (Dependency Behaviour Intelligence)."""

    project_dir: str
    dependencies: tuple[DependencySpec, ...]
    findings: tuple[DependencyRiskFinding, ...]
    unused_or_missing: tuple[str, ...]
    offline_mode: bool = True
    limitations: tuple[str, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_to_dict(self)


def _provenance_from_dict(raw: Any) -> ProvenanceManifest:
    if isinstance(raw, ProvenanceManifest):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("Provenance payload must be a dict")
    return ProvenanceManifest(
        schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
        platform_version=str(raw.get("platform_version", PLATFORM_VERSION)),
        timestamp_utc=str(raw.get("timestamp_utc", "")),
        python_version=str(raw.get("python_version", "")),
        platform=str(raw.get("platform", "")),
        repo_root=str(raw.get("repo_root", "")),
        git_revision=raw.get("git_revision"),
        config_sha256=str(raw.get("config_sha256", "")),
        input_sha256=str(raw.get("input_sha256", "")),
    )


def _domain_assumption_from_dict(raw: Any) -> DomainAssumption:
    if isinstance(raw, DomainAssumption):
        return raw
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


def _replay_outcome_from_dict(raw: Any) -> ReplayOutcome | None:
    if raw is None:
        return None
    if isinstance(raw, ReplayOutcome):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("ReplayOutcome payload must be a dict")
    return ReplayOutcome(
        inputs=dict(raw.get("inputs") or {}),
        old_value_repr=raw.get("old_value_repr"),
        new_value_repr=raw.get("new_value_repr"),
        old_exception=raw.get("old_exception"),
        new_exception=raw.get("new_exception"),
        diverged=bool(raw.get("diverged", False)),
        error=raw.get("error"),
    )


def _semantic_verdict_from_dict(raw: Any) -> SemanticVerdict:
    if isinstance(raw, SemanticVerdict):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("SemanticVerdict payload must be a dict")
    st_raw = raw.get("status", VerdictStatus.UNKNOWN.value)
    status = st_raw if isinstance(st_raw, VerdictStatus) else VerdictStatus(str(st_raw))
    io_raw = raw.get("input_origin")
    input_origin = (
        io_raw
        if isinstance(io_raw, InputOrigin)
        else (InputOrigin(str(io_raw)) if io_raw is not None else None)
    )
    cv_raw = raw.get("contract_violated")
    return SemanticVerdict(
        expr_old=str(raw.get("expr_old", "")),
        expr_new=str(raw.get("expr_new", "")),
        status=status,
        reason=str(raw.get("reason", "")),
        assumptions=_domain_assumption_from_dict(raw.get("assumptions")),
        solver_backend=str(raw.get("solver_backend", "none")),
        solver_candidate=dict(raw["solver_candidate"]) if isinstance(raw.get("solver_candidate"), dict) else raw.get("solver_candidate"),
        verified_witness=dict(raw["verified_witness"]) if isinstance(raw.get("verified_witness"), dict) else raw.get("verified_witness"),
        replay_outcome=_replay_outcome_from_dict(raw.get("replay_outcome")),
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


def _execution_record_from_dict(raw: Any) -> ExecutionRecord:
    if isinstance(raw, ExecutionRecord):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("ExecutionRecord payload must be a dict")
    funcs_raw = raw.get("functions_executed") or ()
    functions_executed = tuple(
        (str(item[0]), str(item[1]))
        for item in funcs_raw
        if isinstance(item, (list, tuple)) and len(item) == 2
    )
    edges_raw = raw.get("call_edges") or ()
    call_edges = tuple(
        ((str(e[0][0]), str(e[0][1])), (str(e[1][0]), str(e[1][1])))
        for e in edges_raw
        if isinstance(e, (list, tuple))
        and len(e) == 2
        and isinstance(e[0], (list, tuple))
        and isinstance(e[1], (list, tuple))
        and len(e[0]) == 2
        and len(e[1]) == 2
    )
    var_snapshots = tuple(dict(item) for item in (raw.get("var_snapshots") or ()) if isinstance(item, dict))
    exceptions = tuple(dict(item) for item in (raw.get("exceptions") or ()) if isinstance(item, dict))
    missing_reasons = tuple(str(r) for r in (raw.get("missing_event_reasons") or ()))
    state_transitions = tuple(dict(item) for item in (raw.get("state_transitions") or ()) if isinstance(item, dict))
    raw_types = raw.get("type_observations")
    type_observations: dict[str, list[str]] = {}
    if isinstance(raw_types, dict):
        for k, v in raw_types.items():
            if isinstance(v, (list, tuple)):
                type_observations[str(k)] = [str(x) for x in v]
    dur_raw = raw.get("duration_ms")
    duration_ms = float(dur_raw) if isinstance(dur_raw, (int, float)) and not isinstance(dur_raw, bool) else None
    mem_raw = raw.get("peak_memory_kb")
    peak_memory_kb = int(mem_raw) if isinstance(mem_raw, (int, float)) and not isinstance(mem_raw, bool) else None
    threads_raw = raw.get("threads_observed", 1)
    threads_observed = int(threads_raw) if isinstance(threads_raw, (int, float)) and not isinstance(threads_raw, bool) else 1
    prov_raw = raw.get("provenance")
    provenance = _provenance_from_dict(prov_raw) if prov_raw is not None else None
    return ExecutionRecord(
        run_id=str(raw.get("run_id", "pending")),
        timestamp_utc=str(raw.get("timestamp_utc", "")),
        entry=str(raw.get("entry", "")),
        mode=str(raw.get("mode", "non_interactive")),
        fingerprint=str(raw.get("fingerprint", "")),
        exit_status=int(raw.get("exit_status", -1)),
        complete=bool(raw.get("complete", False)),
        truncated=bool(raw.get("truncated", False)),
        timed_out=bool(raw.get("timed_out", False)),
        interrupted=bool(raw.get("interrupted", False)),
        stdout_sha256=raw.get("stdout_sha256"),
        stderr_sha256=raw.get("stderr_sha256"),
        inputs=dict(raw.get("inputs") or {}),
        functions_executed=functions_executed,
        call_edges=call_edges,
        var_snapshots=var_snapshots,
        exceptions=exceptions,
        provenance=provenance,
        corrupt=bool(raw.get("corrupt", False)),
        schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
        duration_ms=duration_ms,
        peak_memory_kb=peak_memory_kb,
        threads_observed=threads_observed,
        missing_event_reasons=missing_reasons,
        state_transitions=state_transitions,
        type_observations=type_observations,
    )


def _mutation_site_from_dict(raw: Any) -> MutationSite:
    if isinstance(raw, MutationSite):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("MutationSite payload must be a dict")
    arg_raw = raw.get("arg")
    return MutationSite(
        file=str(raw.get("file", "")),
        idx=int(raw.get("idx", 0)),
        kind=str(raw.get("kind", "")),
        arg=int(arg_raw) if arg_raw is not None else None,
        lineno=int(raw.get("lineno", 0)),
        end_lineno=int(raw.get("end_lineno", 0)),
        orig_src=str(raw.get("orig_src", "")),
    )


def _mutation_result_from_dict(raw: Any) -> MutationResult:
    if isinstance(raw, MutationResult):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("MutationResult payload must be a dict")
    st_raw = raw.get("status", MutantStatus.UNSUPPORTED.value)
    status = st_raw if isinstance(st_raw, MutantStatus) else MutantStatus(str(st_raw))
    at_raw = raw.get("attributed_tests")
    if isinstance(at_raw, str):
        attributed_tests: tuple[str, ...] | str = at_raw
    elif isinstance(at_raw, (list, tuple)):
        attributed_tests = tuple(str(x) for x in at_raw)
    else:
        attributed_tests = ()
    sv_raw = raw.get("semantic_verdict")
    dur_raw = raw.get("duration_ms")
    duration_ms = float(dur_raw) if isinstance(dur_raw, (int, float)) and not isinstance(dur_raw, bool) else None
    return MutationResult(
        site=_mutation_site_from_dict(raw.get("site")),
        mut_src_segment=str(raw.get("mut_src_segment", "")),
        status=status,
        attributed_tests=attributed_tests,
        detail=str(raw.get("detail", "")),
        semantic_verdict=_semantic_verdict_from_dict(sv_raw) if sv_raw is not None else None,
        explanation=str(raw.get("explanation", "")),
        equivalent_reason=str(raw.get("equivalent_reason", "")),
        duration_ms=duration_ms,
        evidence_id=raw.get("evidence_id"),
    )


def _evidence_node_from_dict(raw: Any) -> EvidenceNode:
    if isinstance(raw, EvidenceNode):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("EvidenceNode payload must be a dict")
    ep_raw = raw.get("epistemic_status", EpistemicStatus.UNKNOWN_UNSUPPORTED.value)
    epistemic_status = ep_raw if isinstance(ep_raw, EpistemicStatus) else EpistemicStatus(str(ep_raw))
    ln_raw = raw.get("lineno")
    return EvidenceNode(
        evidence_id=str(raw.get("evidence_id", "")),
        department=str(raw.get("department", "F")),
        epistemic_status=epistemic_status,
        kind=str(raw.get("kind", "")),
        title=str(raw.get("title", "")),
        summary=str(raw.get("summary", "")),
        file=raw.get("file"),
        lineno=int(ln_raw) if ln_raw is not None else None,
        symbol=raw.get("symbol"),
        commit=raw.get("commit"),
        confidence=str(raw.get("confidence", "medium")),
        uncertainty=tuple(str(u) for u in (raw.get("uncertainty") or ())),
        payload=dict(raw.get("payload") or {}),
    )


def _evidence_edge_from_dict(raw: Any) -> EvidenceEdge:
    if isinstance(raw, EvidenceEdge):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("EvidenceEdge payload must be a dict")
    return EvidenceEdge(
        edge_id=str(raw.get("edge_id", "")),
        source_id=str(raw.get("source_id", "")),
        target_id=str(raw.get("target_id", "")),
        relation=str(raw.get("relation", "")),
        justification=str(raw.get("justification", "")),
        evidence_refs=tuple(str(r) for r in (raw.get("evidence_refs") or ())),
    )


def _contradiction_from_dict(raw: Any) -> Contradiction:
    if isinstance(raw, Contradiction):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("Contradiction payload must be a dict")
    return Contradiction(
        contradiction_id=str(raw.get("contradiction_id", "")),
        evidence_ids=tuple(str(e) for e in (raw.get("evidence_ids") or ())),
        category=str(raw.get("category", "")),
        summary=str(raw.get("summary", "")),
        severity=str(raw.get("severity", "warning")),
    )


def _timeline_entry_from_dict(raw: Any) -> TimelineEntry:
    if isinstance(raw, TimelineEntry):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("TimelineEntry payload must be a dict")
    return TimelineEntry(
        seq=int(raw.get("seq", 0)),
        timestamp_utc=raw.get("timestamp_utc"),
        commit=raw.get("commit"),
        department=str(raw.get("department", "F")),
        event_type=str(raw.get("event_type", "")),
        summary=str(raw.get("summary", "")),
        evidence_ids=tuple(str(e) for e in (raw.get("evidence_ids") or ())),
    )


def _correlated_finding_from_dict(raw: Any) -> CorrelatedFinding:
    if isinstance(raw, CorrelatedFinding):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("CorrelatedFinding payload must be a dict")
    ek_raw = raw.get("evidence_kind", EvidenceKind.HYPOTHESIS.value)
    evidence_kind = ek_raw if isinstance(ek_raw, EvidenceKind) else EvidenceKind(str(ek_raw))
    ep_raw = raw.get("epistemic_status")
    epistemic_status: EpistemicStatus | None
    if ep_raw is None:
        epistemic_status = None
    elif isinstance(ep_raw, EpistemicStatus):
        epistemic_status = ep_raw
    else:
        epistemic_status = EpistemicStatus(str(ep_raw))
    ln_raw = raw.get("lineno")
    sv_raw = raw.get("semantic_verdict")
    mr_raw = raw.get("mutation_result")
    return CorrelatedFinding(
        finding_id=str(raw.get("finding_id", "")),
        evidence_kind=evidence_kind,
        title=str(raw.get("title", "")),
        summary=str(raw.get("summary", "")),
        file=raw.get("file"),
        lineno=int(ln_raw) if ln_raw is not None else None,
        semantic_verdict=_semantic_verdict_from_dict(sv_raw) if sv_raw is not None else None,
        mutation_result=_mutation_result_from_dict(mr_raw) if mr_raw is not None else None,
        details=dict(raw.get("details") or {}),
        evidence_id=raw.get("evidence_id"),
        epistemic_status=epistemic_status,
        confidence=str(raw.get("confidence", "medium")),
        uncertainty_reasons=tuple(str(u) for u in (raw.get("uncertainty_reasons") or ())),
        related_evidence_ids=tuple(str(r) for r in (raw.get("related_evidence_ids") or ())),
    )


def _correlated_report_from_dict(
    raw: Any,
    fallback_provenance: ProvenanceManifest | None = None,
) -> CorrelatedReport:
    if isinstance(raw, CorrelatedReport):
        return raw
    if not isinstance(raw, dict):
        raise ValueError("CorrelatedReport payload must be a dict")
    prov_raw = raw.get("provenance")
    if prov_raw is not None:
        prov = _provenance_from_dict(prov_raw)
    elif fallback_provenance is not None:
        prov = fallback_provenance
    else:
        prov = _provenance_from_dict({})
    return CorrelatedReport(
        report_sha256=str(raw.get("report_sha256", "")),
        provenance=prov,
        findings=tuple(_correlated_finding_from_dict(f) for f in (raw.get("findings") or ())),
        summary_metrics=dict(raw.get("summary_metrics") or {}),
        limitations=tuple(str(lim) for lim in (raw.get("limitations") or ())),
        schema_version=str(raw.get("schema_version", SCHEMA_VERSION)),
        evidence_graph=dict(raw.get("evidence_graph") or {}),
        contradictions=tuple(dict(c) for c in (raw.get("contradictions") or ()) if isinstance(c, dict)),
        timeline=tuple(dict(t) for t in (raw.get("timeline") or ()) if isinstance(t, dict)),
    )


def investigation_result_from_dict(data: dict[str, Any]) -> InvestigationResult:
    """Reconstruct an InvestigationResult and nested contracts from a JSON dict."""
    if isinstance(data, InvestigationResult):
        return data
    if not isinstance(data, dict):
        raise ValueError("Investigation data must be a dict")

    prov_raw = data.get("provenance")
    cr_raw = data.get("correlated_report")
    if prov_raw is not None:
        prov = _provenance_from_dict(prov_raw)
    elif isinstance(cr_raw, dict) and cr_raw.get("provenance") is not None:
        prov = _provenance_from_dict(cr_raw["provenance"])
    else:
        prov = _provenance_from_dict({})

    if cr_raw is not None:
        correlated_report = _correlated_report_from_dict(cr_raw, fallback_provenance=prov)
    else:
        correlated_report = CorrelatedReport(
            report_sha256=str(data.get("report_sha256", "")),
            provenance=prov,
        )

    rt_cmp = data.get("runtime_comparison")
    drift_rep = data.get("drift_report")
    flakiness_rep = data.get("flakiness_report")
    dependency_rep = data.get("dependency_report")
    return InvestigationResult(
        investigation_id=str(data.get("investigation_id", "")),
        report_sha256=str(data.get("report_sha256", correlated_report.report_sha256)),
        provenance=prov,
        correlated_report=correlated_report,
        source_graph=dict(data.get("source_graph") or {}),
        impact_analysis=dict(data.get("impact_analysis") or {}),
        semantic_verdicts=tuple(_semantic_verdict_from_dict(v) for v in (data.get("semantic_verdicts") or ())),
        runtime_records=tuple(_execution_record_from_dict(r) for r in (data.get("runtime_records") or ())),
        runtime_comparison=dict(rt_cmp) if isinstance(rt_cmp, dict) else rt_cmp,
        mutation_results=tuple(_mutation_result_from_dict(m) for m in (data.get("mutation_results") or ())),
        mutation_summary=dict(data.get("mutation_summary") or {}),
        synthesized_tests=tuple(dict(t) for t in (data.get("synthesized_tests") or ()) if isinstance(t, dict)),
        history_summary=dict(data.get("history_summary") or {}),
        nodes=tuple(_evidence_node_from_dict(n) for n in (data.get("nodes") or ())),
        edges=tuple(_evidence_edge_from_dict(e) for e in (data.get("edges") or ())),
        contradictions=tuple(_contradiction_from_dict(c) for c in (data.get("contradictions") or ())),
        timeline=tuple(_timeline_entry_from_dict(t) for t in (data.get("timeline") or ())),
        classification_summary=dict(data.get("classification_summary") or {}),
        limitations=tuple(str(lim) for lim in (data.get("limitations") or ())),
        intent_assessments=tuple(dict(a) for a in (data.get("intent_assessments") or ()) if isinstance(a, dict)),
        drift_report=dict(drift_rep) if isinstance(drift_rep, dict) else drift_rep,
        flakiness_report=dict(flakiness_rep) if isinstance(flakiness_rep, dict) else flakiness_rep,
        dependency_report=dict(dependency_rep) if isinstance(dependency_rep, dict) else dependency_rep,
        reproducers=tuple(dict(r) for r in (data.get("reproducers") or ()) if isinstance(r, dict)),
        propagation_reports=tuple(dict(p) for p in (data.get("propagation_reports") or ()) if isinstance(p, dict)),
        root_cause_groups=tuple(dict(g) for g in (data.get("root_cause_groups") or ()) if isinstance(g, dict)),
        discovery_budget=dict(data["discovery_budget"]) if isinstance(data.get("discovery_budget"), dict) else None,
        schema_version=str(data.get("schema_version", INVESTIGATION_SCHEMA_VERSION)),
    )
