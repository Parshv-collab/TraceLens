"""Data contracts for the Open-Ended Discovery Evaluation benchmark."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class EvalSplit(str, Enum):
    DEV = "dev"
    VAL = "val"
    HELD_OUT = "held_out"


class ChallengeCategory(str, Enum):
    DC1_PACKAGE_IMPORTS = "DC-1"
    DC2_ZERO_TEST = "DC-2"
    DC3_CONSTANTS_CALLERS = "DC-3"
    DC4_STATEFUL_OBJECTS = "DC-4"
    DC5_DECORATORS_ASYNC = "DC-5"
    DC6_DYNAMIC_PACKAGE = "DC-6"
    DC7_ERROR_INTENT = "DC-7"
    DC8_HONEST_ABSTENTION = "DC-8"


class GroundTruthKind(str, Enum):
    CONFIRMED_REGRESSION = "confirmed_regression"
    ACTIONABLE_DIVERGENCE = "actionable_divergence"
    NON_REGRESSION = "non_regression"
    NON_REGRESSION_VALIDATION = "non_regression_validation"
    ABSTAIN = "abstain"


@dataclass(frozen=True)
class DiscoveryEvalCase:
    """Single pinned unfamiliar-OSS evaluation case."""

    case_id: str
    split: EvalSplit
    category: ChallengeCategory
    repo_name: str
    repo_url: str
    base_sha: str
    head_sha: str
    ground_truth: GroundTruthKind
    title: str
    target_file: str
    target_symbol: str
    gt_evidence: str
    gt_reproducer: str
    strip_tests: bool = False
    static_only: bool = False
    module_subpath: str = "."
    tags: tuple[str, ...] = ()

    def is_positive(self) -> bool:
        return self.ground_truth in (
            GroundTruthKind.CONFIRMED_REGRESSION,
            GroundTruthKind.ACTIONABLE_DIVERGENCE,
        )


@dataclass
class EvalRunRecord:
    """Measured outcome of one TraceLens run against one DiscoveryEvalCase."""

    case_id: str
    split: str
    category: str
    repo_name: str
    ground_truth: str
    mode: str
    strict_confirmed: int
    actionable_diffs: int
    unresolved_diffs: int
    equivalents: int
    unknowns: int
    unsupporteds: int
    matched_root: bool
    reproducer_count: int
    reproducer_valid_count: int
    epistemic_violation: bool
    violation_reasons: list[str] = field(default_factory=list)
    outcome_bucket: str = ""
    runtime_s: float = 0.0
    error: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "split": self.split,
            "category": self.category,
            "repo_name": self.repo_name,
            "ground_truth": self.ground_truth,
            "mode": self.mode,
            "strict_confirmed": self.strict_confirmed,
            "actionable_diffs": self.actionable_diffs,
            "unresolved_diffs": self.unresolved_diffs,
            "equivalents": self.equivalents,
            "unknowns": self.unknowns,
            "unsupporteds": self.unsupporteds,
            "matched_root": self.matched_root,
            "reproducer_count": self.reproducer_count,
            "reproducer_valid_count": self.reproducer_valid_count,
            "epistemic_violation": self.epistemic_violation,
            "violation_reasons": list(self.violation_reasons),
            "outcome_bucket": self.outcome_bucket,
            "runtime_s": self.runtime_s,
            "error": self.error,
            "summary": dict(self.summary),
        }
