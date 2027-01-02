"""Open/Closed Investigation Pipeline registry and shared context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable

from tracelens.contracts import (
    ChangeIntentContract,
    ExecutionRecord,
    InvestigationResult,
    MutationResult,
    SemanticVerdict,
)
from tracelens.security import ExecutionPolicy, RedactionPolicy


@runtime_checkable
class InvestigationStage(Protocol):
    """Protocol for a single pluggable investigation pipeline stage."""

    name: str
    order: int

    def run(self, ctx: InvestigationContext) -> None:
        """Execute this stage, mutating `ctx` in place."""


@dataclass(frozen=True)
class FunctionStage:
    """Adapter turning a plain callable into an InvestigationStage."""

    name: str
    order: int
    fn: Callable[[InvestigationContext], None]

    def run(self, ctx: InvestigationContext) -> None:
        self.fn(ctx)


STAGE_REGISTRY: list[InvestigationStage] = []


def register_stage(name: str, order: int) -> Callable[[Callable[[InvestigationContext], None]], Callable[[InvestigationContext], None]]:
    """Register a stage function into STAGE_REGISTRY in Open/Closed fashion."""

    def _decorator(fn: Callable[[InvestigationContext], None]) -> Callable[[InvestigationContext], None]:
        STAGE_REGISTRY[:] = [s for s in STAGE_REGISTRY if s.name != name]
        STAGE_REGISTRY.append(FunctionStage(name=name, order=order, fn=fn))
        return fn

    return _decorator


@dataclass
class InvestigationContext:
    """Mutable shared state passed through registered InvestigationStage steps."""

    repo_root: str
    repo_real: str
    base_rev: str
    head_rev: str
    rel_src: str
    rel_tests: str
    tests_abs: str
    rel_entry: str | None
    run_runtime: bool
    run_mutation: bool
    synth_tests: bool
    max_commits: int
    bisect_on_regression: bool
    effective_policy: ExecutionPolicy
    redaction: RedactionPolicy
    read_only: bool
    is_git: bool
    active_contract: ChangeIntentContract | None = None
    validated_capsule_out: str | None = None
    hooks: dict[str, Callable[..., Any]] = field(default_factory=dict)
    extra_limitations: list[str] = field(default_factory=list)

    # Stage A outputs
    changed_map: dict[str, set[int]] = field(default_factory=dict)
    current_runtime_records: list[Any] = field(default_factory=list)
    renames: dict[str, str] = field(default_factory=dict)
    reverse_renames: dict[str, str] = field(default_factory=dict)
    old_tree_files: dict[str, str] = field(default_factory=dict)
    new_tree_files: dict[str, str] = field(default_factory=dict)
    full_old_tree: dict[str, str] = field(default_factory=dict)
    full_new_tree: dict[str, str] = field(default_factory=dict)
    tree_diff: dict[str, Any] = field(default_factory=lambda: {"file_diffs": {}, "cross_file_moves": [], "edits": []})
    source_change: Any = None
    project_graph: Any = None
    extended_graph_intel: Any = None
    impact: Any = None

    # Stage C outputs
    all_runs: list[dict[str, Any]] = field(default_factory=list)
    runtime_records: list[ExecutionRecord] = field(default_factory=list)
    mined_domains: dict[str, Any] = field(default_factory=dict)
    runtime_comparison: dict[str, Any] | None = None

    # Stage B/E outputs
    hist: dict[str, Any] | None = None
    semantic_verdicts: list[SemanticVerdict] = field(default_factory=list)
    semantic_metadata: list[dict[str, Any]] = field(default_factory=list)
    callable_sources_for_synth: list[tuple[str, str | None, int, str | None, str | None, SemanticVerdict]] = field(default_factory=list)
    evolution_timelines: list[Any] = field(default_factory=list)
    bisect_results: list[Any] = field(default_factory=list)
    propagation_reports: list[Any] = field(default_factory=list)
    root_cause_groups: list[Any] = field(default_factory=list)

    # Stage D + Synth outputs
    mutation_results: list[MutationResult] = field(default_factory=list)
    mutation_summary: dict[str, Any] = field(default_factory=dict)
    synthesized_tests: list[Any] = field(default_factory=list)
    line_map: dict[tuple[str, int], list[str]] = field(default_factory=dict)
    imp_lines: set[tuple[str, int]] = field(default_factory=set)
    baseline_tests_failed: bool = False
    originals: dict[str, str] = field(default_factory=dict)
    chosen_framework: str = "pytest"

    # Stage C2-C4 & Stage 5 flags
    check_drift: bool = False
    include_flakiness: bool = False
    run_flakiness: bool = False
    include_dependencies: bool = False
    verify_patches: bool = False
    verified_patches: list[dict[str, Any]] = field(default_factory=list)
    open_ended: bool = False
    discovery_budget: Any = None
    snapshot_cache: Any = None
    started_monotonic: float = 0.0
    budget_exhausted_notes: list[str] = field(default_factory=list)
    validate_history: bool = False
    historical_discovery: dict[str, Any] | None = None
    historical_validations: list[dict[str, Any]] = field(default_factory=list)

    # Stage F final output
    result: InvestigationResult | None = None


def run_pipeline(
    ctx: InvestigationContext,
    stages: list[InvestigationStage] | None = None,
) -> InvestigationResult:
    """Execute registered investigation stages in order and return the final InvestigationResult."""
    active_stages = sorted(stages if stages is not None else STAGE_REGISTRY, key=lambda s: s.order)
    for stage in active_stages:
        stage.run(ctx)
    if ctx.result is None:
        raise RuntimeError("Investigation pipeline completed without producing an InvestigationResult.")
    return ctx.result
