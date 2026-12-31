"""Typed data contracts for Stage 6B external ground-truth benchmarking."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class DatasetSplit(str, Enum):
    """Dataset split discipline preventing tuning on held-out cases."""

    DEVELOPMENT = "development"
    VALIDATION = "validation"
    HELD_OUT = "held_out"


class GroundTruthLabel(str, Enum):
    """Independently verified ground-truth labels (never derived from TraceLens)."""

    CONFIRMED_REGRESSION = "confirmed_regression"
    EQUIVALENT = "equivalent"
    INTENTIONAL_CHANGE = "intentional_change"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class Stage6BCase:
    """Single external OSS commit scenario with independent parent/fix verification."""

    case_id: str
    repo_name: str
    repo_url: str
    fix_sha: str
    parent_sha: str
    split: DatasetSplit
    title: str
    ground_truth: GroundTruthLabel
    ground_truth_evidence: str
    target_file: str
    target_func: str
    module_name: str
    test_file: str | None = None
    is_method: bool = False
    reproducer_code: str = ""
    tags: tuple[str, ...] = ()

    def is_positive_regression(self) -> bool:
        return self.ground_truth == GroundTruthLabel.CONFIRMED_REGRESSION

    def adapter_view(self) -> dict[str, Any]:
        """Strictly isolated input exposed to tool adapters (no labels or reproducers)."""
        return {
            "case_id": self.case_id,
            "repo_name": self.repo_name,
            "base_rev": self.parent_sha,
            "head_rev": self.fix_sha,
            "target_file": self.target_file,
            "target_func": self.target_func,
            "module_name": self.module_name,
            "test_file": self.test_file,
            "is_method": self.is_method,
        }


@dataclass(frozen=True)
class ToolRunRecord:
    """Normalized execution record for one tool on one Stage6BCase."""

    tool_name: str
    tool_version: str
    case_id: str
    split: str
    status: str  # "regression" | "equivalent" | "unknown" | "unsupported" | "timeout" | "error"
    applicable: bool
    predicted_positive: bool
    witness: dict[str, Any] | None
    reproducer_valid: bool | None
    core_evidence_fields: tuple[str, ...]
    core_evidence_completeness: float
    extended_fields: tuple[str, ...]
    runtime_s: float
    peak_memory_kb: float
    timed_out: bool = False
    exit_code: int | None = None
    raw_artifact_path: str | None = None
    error_detail: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "case_id": self.case_id,
            "split": self.split,
            "status": self.status,
            "applicable": self.applicable,
            "predicted_positive": self.predicted_positive,
            "witness": self.witness,
            "reproducer_valid": self.reproducer_valid,
            "core_evidence_fields": list(self.core_evidence_fields),
            "core_evidence_completeness": round(self.core_evidence_completeness, 4),
            "extended_fields": list(self.extended_fields),
            "runtime_s": round(self.runtime_s, 4),
            "peak_memory_kb": round(self.peak_memory_kb, 1),
            "timed_out": self.timed_out,
            "exit_code": self.exit_code,
            "raw_artifact_path": self.raw_artifact_path,
            "error_detail": self.error_detail,
            "metadata": self.metadata,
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
    mean_core_evidence_completeness: float
    unsupported_rate: float
    unknown_rate: float
    false_equivalence_rate: float
    timeout_rate: float
    total_runtime_s: float
    mean_runtime_s: float
    mean_peak_memory_kb: float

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
            "reproducer_validity_rate": (
                round(self.reproducer_validity_rate, 4)
                if self.reproducer_validity_rate is not None
                else None
            ),
            "mean_core_evidence_completeness": round(self.mean_core_evidence_completeness, 4),
            "unsupported_rate": round(self.unsupported_rate, 4),
            "unknown_rate": round(self.unknown_rate, 4),
            "false_equivalence_rate": round(self.false_equivalence_rate, 4),
            "timeout_rate": round(self.timeout_rate, 4),
            "total_runtime_s": round(self.total_runtime_s, 4),
            "mean_runtime_s": round(self.mean_runtime_s, 4),
            "mean_peak_memory_kb": round(self.mean_peak_memory_kb, 1),
        }
