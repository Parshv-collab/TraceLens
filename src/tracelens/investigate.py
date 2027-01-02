"""Central Investigation Orchestrator facade (Departments A-F) for TraceLens."""

from __future__ import annotations

from typing import Any

import tracelens.investigation.stage_correlation  # noqa: F401
import tracelens.investigation.stage_history_validation  # noqa: F401
import tracelens.investigation.stage_mutation_synth  # noqa: F401
import tracelens.investigation.stage_propagation  # noqa: F401
import tracelens.investigation.stage_runtime_semantic  # noqa: F401
import tracelens.investigation.stage_source  # noqa: F401
from tracelens.contracts import ChangeIntentContract, DiscoveryBudget, InvestigationResult
from tracelens.history_intel.commits import analyze_commit_diff
from tracelens.investigation.classification import (
    compute_classification_summary as _compute_classification_summary,
)
from tracelens.investigation.models import domain_assumption_from_dict as _domain_assumption_from_dict
from tracelens.investigation.models import module_name_from_rel as _module_name_from_rel
from tracelens.investigation.models import nodes_edges_from_graph_dict as _nodes_edges_from_graph_dict
from tracelens.investigation.models import read_text_safe as _read_text_safe
from tracelens.investigation.models import semantic_verdict_from_dict as _semantic_verdict_from_dict
from tracelens.investigation.path_utils import build_investigation_context
from tracelens.investigation.path_utils import resolve_output_path as _resolve_output_path
from tracelens.investigation.path_utils import validate_output_path as _validate_output_path
from tracelens.investigation.pipeline import run_pipeline
from tracelens.path_guards import check_parts_no_escaping_symlinks as _check_parts_no_escaping_symlinks
from tracelens.path_guards import is_git_repo as _is_git_repo
from tracelens.security import ExecutionPolicy
from tracelens.source.cache import discover_project_incremental
from tracelens.source.discovery import discover_project

__all__ = [
    "_check_parts_no_escaping_symlinks",
    "_compute_classification_summary",
    "_domain_assumption_from_dict",
    "_is_git_repo",
    "_module_name_from_rel",
    "_nodes_edges_from_graph_dict",
    "_read_text_safe",
    "_resolve_output_path",
    "_semantic_verdict_from_dict",
    "_validate_output_path",
    "discover_behavioural_bugs",
    "run_investigation",
]


def run_investigation(
    repo_root: str,
    base_rev: str = "HEAD",
    head_rev: str = "HEAD",
    src: str = ".",
    tests_dir: str = "tests",
    entry: str | None = None,
    run_runtime: bool = False,
    run_mutation: bool = False,
    synth_tests: bool = False,
    max_commits: int = 20,
    bisect_on_regression: bool = False,
    policy: ExecutionPolicy | None = None,
    *,
    read_only: bool = True,
    intent_contract_path: str | None = None,
    intent_contract: ChangeIntentContract | None = None,
    export_capsule_path: str | None = None,
    check_drift: bool = False,
    include_flakiness: bool = False,
    run_flakiness: bool = False,
    include_dependencies: bool = False,
    allow_sandboxed_propagation: bool = False,
    validate_history: bool = False,
    verify_patches: bool = False,
    open_ended: bool = False,
    budget: DiscoveryBudget | dict[str, Any] | None = None,
    snapshot_cache: Any = None,
) -> InvestigationResult:
    """Orchestrate Departments A-F into a unified, evidence-linked InvestigationResult."""
    ctx = build_investigation_context(
        repo_root=repo_root, base_rev=base_rev, head_rev=head_rev, src=src, tests_dir=tests_dir,
        entry=entry, run_runtime=run_runtime, run_mutation=run_mutation, synth_tests=synth_tests,
        max_commits=max_commits, bisect_on_regression=bisect_on_regression, policy=policy,
        read_only=read_only, intent_contract_path=intent_contract_path, intent_contract=intent_contract,
        export_capsule_path=export_capsule_path, check_drift=check_drift,
        include_flakiness=include_flakiness, run_flakiness=run_flakiness,
        include_dependencies=include_dependencies,
        allow_sandboxed_propagation=allow_sandboxed_propagation,
        validate_history=validate_history,
        verify_patches=verify_patches,
        open_ended=open_ended,
        budget=budget,
        snapshot_cache=snapshot_cache,
        hooks={
            "discover_project_incremental": discover_project_incremental,
            "discover_project": discover_project,
            "analyze_commit_diff": analyze_commit_diff,
        },
    )
    return run_pipeline(ctx)


def discover_behavioural_bugs(
    repo_root: str,
    base_rev: str = "HEAD~1",
    head_rev: str = "HEAD",
    src: str = ".",
    tests_dir: str = "tests",
    policy: ExecutionPolicy | None = None,
    *,
    read_only: bool = True,
    max_commits: int = 20,
    intent_contract_path: str | None = None,
    intent_contract: ChangeIntentContract | None = None,
    export_capsule_path: str | None = None,
    validate_history: bool = False,
    verify_patches: bool = True,
    budget: DiscoveryBudget | dict[str, Any] | None = None,
    snapshot_cache: Any = None,
) -> InvestigationResult:
    """Unified open-ended behavioural discovery entrypoint enabling D1-D5 inside OsSandbox."""
    eff_policy = policy
    if eff_policy is None:
        eff_policy = ExecutionPolicy(
            allow_execution=True,
            allow_sandboxed_propagation=True,
            allow_constructor_hydration=True,
            allow_forward_caller_exploration=True,
        )
    return run_investigation(
        repo_root=repo_root,
        base_rev=base_rev,
        head_rev=head_rev,
        src=src,
        tests_dir=tests_dir,
        max_commits=max_commits,
        policy=eff_policy,
        read_only=read_only,
        intent_contract_path=intent_contract_path,
        intent_contract=intent_contract,
        export_capsule_path=export_capsule_path,
        allow_sandboxed_propagation=eff_policy.allow_execution,
        validate_history=validate_history,
        verify_patches=verify_patches,
        open_ended=True,
        budget=budget,
        snapshot_cache=snapshot_cache,
    )
