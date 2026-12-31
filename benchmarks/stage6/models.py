"""Typed data contracts for Stage 6 comparative accuracy benchmarking."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class GroundTruthLabel(str, Enum):
    """Independently established ground-truth categories (never set by TraceLens)."""

    CONFIRMED_REGRESSION = "confirmed_regression"
    INTENTIONAL_CHANGE = "intentional_change"
    BEHAVIOURALLY_DIFFERENT_VALID = "behaviourally_different_valid"
    EQUIVALENT = "equivalent"
    UNKNOWN = "unknown"
    UNSUPPORTED = "unsupported"
    NONDETERMINISTIC = "nondeterministic"


class DatasetCategory(str, Enum):
    """Dataset composition categories A-M."""

    REAL_WORLD_OSS = "A_real_world_oss"
    HISTORICAL_DEFECT = "B_historical_defect"
    SEEDED_REGRESSION = "C_seeded_regression"
    INTENTIONAL_CHANGE = "D_intentional_change"
    BOUNDARY_CHANGE = "E_boundary_change"
    EXCEPTION_CHANGE = "F_exception_change"
    CROSS_MODULE_CALLER = "G_cross_module_caller"
    DEPENDENCY_FRAMEWORK = "H_dependency_framework"
    WITH_EXISTING_TESTS = "I_with_existing_tests"
    ZERO_SUPPLIED_TESTS = "J_zero_supplied_tests"
    DYNAMIC_PYTHON = "K_dynamic_python"
    NONDETERMINISTIC_STATE = "L_nondeterministic_state"
    UNSUPPORTED_CONSTRUCT = "M_unsupported_construct"


@dataclass(frozen=True)
class BenchmarkCase:
    """Single reproducible benchmark scenario with independent ground truth."""

    case_id: str
    title: str
    category: DatasetCategory
    ground_truth: GroundTruthLabel
    ground_truth_evidence: str
    has_tests: bool
    is_historical: bool = False
    target_file: str = "app.py"
    target_func: str = "target"
    old_files: dict[str, str] = field(default_factory=dict)
    new_files: dict[str, str] = field(default_factory=dict)
    test_files: dict[str, str] = field(default_factory=dict)
    expected_witness: dict[str, Any] | None = None
    expected_caller: str | None = None
    expected_intent: str | None = None
    oracle_expr: str | None = None  # Python expression over (inputs, ok, ret_repr, exc_type)
    lab_repo_path: str | None = None
    lab_base_rev: str | None = None
    lab_head_rev: str | None = None
    tags: tuple[str, ...] = ()

    def is_positive_regression(self) -> bool:
        return self.ground_truth == GroundTruthLabel.CONFIRMED_REGRESSION

    def is_negative_non_regression(self) -> bool:
        return self.ground_truth in (
            GroundTruthLabel.INTENTIONAL_CHANGE,
            GroundTruthLabel.BEHAVIOURALLY_DIFFERENT_VALID,
            GroundTruthLabel.EQUIVALENT,
            GroundTruthLabel.NONDETERMINISTIC,
            GroundTruthLabel.UNKNOWN,
            GroundTruthLabel.UNSUPPORTED,
        )


@dataclass(frozen=True)
class ToolRunRecord:
    """Normalized output of one comparator on one BenchmarkCase."""

    tool_name: str
    tool_version: str
    case_id: str
    status: str  # "regression" | "equivalent" | "different_valid" | "unknown" | "unsupported" | "timeout" | "error"
    applicable: bool
    predicted_positive: bool
    witness: dict[str, Any] | None
    reproducer_valid: bool | None
    evidence_fields_present: tuple[str, ...]
    evidence_completeness: float
    runtime_s: float
    peak_memory_kb: float
    timed_out: bool = False
    detected_caller: str | None = None
    detected_intent: str | None = None
    historical_verdict: str | None = None
    raw_output: str = ""
    error_detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "case_id": self.case_id,
            "status": self.status,
            "applicable": self.applicable,
            "predicted_positive": self.predicted_positive,
            "witness": self.witness,
            "reproducer_valid": self.reproducer_valid,
            "evidence_fields_present": list(self.evidence_fields_present),
            "evidence_completeness": self.evidence_completeness,
            "runtime_s": round(self.runtime_s, 4),
            "peak_memory_kb": round(self.peak_memory_kb, 1),
            "timed_out": self.timed_out,
            "detected_caller": self.detected_caller,
            "detected_intent": self.detected_intent,
            "historical_verdict": self.historical_verdict,
            "error_detail": self.error_detail,
        }


@dataclass(frozen=True)
class ComparatorMetrics:
    """Auditable metrics for one comparator across an explicit denominator."""

    tool_name: str
    tool_version: str
    total_cases: int
    applicable_cases: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    actionable_yield: int
    reproducer_validity_rate: float | None
    mean_evidence_completeness: float
    unsupported_rate: float
    unknown_rate: float
    false_equivalence_rate: float
    timeout_rate: float
    total_runtime_s: float
    mean_runtime_s: float
    mean_peak_memory_kb: float
    throughput_cases_per_sec: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "total_cases": self.total_cases,
            "applicable_cases": self.applicable_cases,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "actionable_yield": self.actionable_yield,
            "reproducer_validity_rate": round(self.reproducer_validity_rate, 4) if self.reproducer_validity_rate is not None else None,
            "mean_evidence_completeness": round(self.mean_evidence_completeness, 4),
            "unsupported_rate": round(self.unsupported_rate, 4),
            "unknown_rate": round(self.unknown_rate, 4),
            "false_equivalence_rate": round(self.false_equivalence_rate, 4),
            "timeout_rate": round(self.timeout_rate, 4),
            "total_runtime_s": round(self.total_runtime_s, 4),
            "mean_runtime_s": round(self.mean_runtime_s, 4),
            "mean_peak_memory_kb": round(self.mean_peak_memory_kb, 1),
            "throughput_cases_per_sec": round(self.throughput_cases_per_sec, 4),
        }
