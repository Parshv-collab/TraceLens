"""Output path validation and investigation input validation helpers."""

from __future__ import annotations

import dataclasses
import os
import pathlib
import time
from typing import Any, Callable

from tracelens.contracts import ChangeIntentContract, DiscoveryBudget, discovery_budget_from_dict
from tracelens.intent.loader import load_intent_contract
from tracelens.investigation.pipeline import InvestigationContext
from tracelens.path_guards import check_parts_no_escaping_symlinks, is_git_repo
from tracelens.security import (
    ExecutionPolicy,
    RedactionPolicy,
    ResourceLimits,
    safe_resolve_under,
    validate_git_ref,
)
from tracelens.source.snapshot_cache import GLOBAL_DISCOVERY_CACHE, SnapshotArtifactCache


def resolve_output_path(out_path: str) -> str:
    """Resolve and validate an output path against NUL/control bytes, traversal, and escaping symlinks."""
    if not isinstance(out_path, str) or not out_path:
        raise ValueError("Output path must be a non-empty string")
    if "\x00" in out_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in out_path):
        raise ValueError(f"Output path contains forbidden characters: {out_path!r}")
    if not os.path.isabs(out_path):
        base = os.getcwd()
        base_real = os.path.realpath(base)
        raw_parts = pathlib.Path(out_path).parts
        check_parts_no_escaping_symlinks(raw_parts, base_real, out_path, is_abs=False)
        abs_candidate = os.path.abspath(os.path.join(base_real, out_path))
        abs_parts = pathlib.Path(abs_candidate).parts
        check_parts_no_escaping_symlinks(abs_parts, abs_parts[0], out_path, is_abs=True)
        return safe_resolve_under(base, out_path)

    raw_parts = pathlib.Path(out_path).parts
    check_parts_no_escaping_symlinks(raw_parts, raw_parts[0], out_path, is_abs=True)
    abs_path = os.path.abspath(out_path)
    abs_parts = pathlib.Path(abs_path).parts
    check_parts_no_escaping_symlinks(abs_parts, abs_parts[0], out_path, is_abs=True)

    parent_real = os.path.realpath(os.path.dirname(abs_path))
    resolved = os.path.realpath(out_path)
    if os.path.islink(out_path) and os.path.commonpath([parent_real, resolved]) != parent_real:
        raise ValueError(f"Output path symlink escapes directory: {out_path}")
    return resolved


def validate_output_path(out_path: str) -> str:
    """Validate an output artifact path and ensure its parent directory exists."""
    resolved = resolve_output_path(out_path)
    parent_dir = os.path.dirname(resolved)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    return resolved


def resolve_intent_contract(
    intent_contract_path: str | None,
    intent_contract: ChangeIntentContract | None,
) -> ChangeIntentContract | None:
    """Validate and load optional ChangeIntentContract."""
    if intent_contract_path is not None and intent_contract is not None:
        raise ValueError("Cannot specify both intent_contract_path and intent_contract.")
    if intent_contract_path is None:
        return intent_contract
    if (
        not isinstance(intent_contract_path, str)
        or not intent_contract_path
        or "\x00" in intent_contract_path
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in intent_contract_path)
    ):
        raise ValueError(f"Invalid intent contract path: {intent_contract_path!r}")
    return load_intent_contract(intent_contract_path)


def resolve_execution_policy(
    policy: ExecutionPolicy | None,
    *,
    run_runtime: bool,
    run_mutation: bool,
    synth_tests: bool,
    run_flakiness: bool,
    allow_sandboxed_propagation: bool = False,
    validate_history: bool = False,
    open_ended: bool = False,
) -> ExecutionPolicy:
    """Validate or construct an ExecutionPolicy for the requested investigation flags.

    Target execution requires an explicit opt-in through an execution flag or an
    explicit policy with `allow_execution=True`. `read_only` only prevents
    writes into the target repository and does not override that opt-in.
    """
    hard_requested_exec = run_runtime or run_mutation or synth_tests or run_flakiness or allow_sandboxed_propagation
    requested_exec = hard_requested_exec or validate_history or open_ended
    if policy is not None:
        if not policy.allow_execution and hard_requested_exec:
            raise ValueError("Target code or test execution requested but disallowed by ExecutionPolicy.")
        if open_ended and policy.allow_execution:
            return dataclasses.replace(
                policy,
                allow_sandboxed_propagation=True,
                allow_constructor_hydration=True,
                allow_forward_caller_exploration=True,
            )
        return policy
    return ExecutionPolicy(
        allow_execution=bool(requested_exec),
        limits=ResourceLimits(),
        allow_runtime_tracing=bool(run_runtime),
        allow_mutation_execution=bool(run_mutation or synth_tests),
        allow_replay_builtins=False,
        allow_sandboxed_propagation=bool((allow_sandboxed_propagation or open_ended) and requested_exec),
        allow_constructor_hydration=bool(open_ended and requested_exec),
        allow_forward_caller_exploration=bool(open_ended and requested_exec),
    )


def _validate_repo_and_capsule(
    repo_root: str,
    export_capsule_path: str | None,
    read_only: bool,
) -> tuple[str, str | None]:
    if not isinstance(repo_root, str) or "\x00" in repo_root:
        raise ValueError("Invalid repo_root path")
    repo_real = os.path.realpath(repo_root)
    if not os.path.isdir(repo_real):
        raise FileNotFoundError(f"Repository directory not found: {repo_root}")
    validated_capsule_out: str | None = None
    if export_capsule_path is not None:
        resolved_cap = resolve_output_path(export_capsule_path)
        if read_only and os.path.commonpath([repo_real, resolved_cap]) == repo_real:
            raise ValueError(f"Cannot export capsule inside repo_root when read_only=True: {export_capsule_path}")
        validated_capsule_out = resolved_cap
    return repo_real, validated_capsule_out


def build_investigation_context(
    *,
    repo_root: str, base_rev: str, head_rev: str, src: str, tests_dir: str, entry: str | None,
    run_runtime: bool, run_mutation: bool, synth_tests: bool, max_commits: int, bisect_on_regression: bool,
    policy: ExecutionPolicy | None, read_only: bool, intent_contract_path: str | None,
    intent_contract: ChangeIntentContract | None, export_capsule_path: str | None,
    check_drift: bool, include_flakiness: bool, run_flakiness: bool, include_dependencies: bool,
    hooks: dict[str, Callable[..., Any]], allow_sandboxed_propagation: bool = False,
    validate_history: bool = False, verify_patches: bool = False,
    open_ended: bool = False, budget: DiscoveryBudget | dict[str, Any] | None = None,
    snapshot_cache: SnapshotArtifactCache | None = None,
) -> InvestigationContext:
    """Validate inputs and construct an InvestigationContext."""
    repo_real, validated_capsule_out = _validate_repo_and_capsule(repo_root, export_capsule_path, read_only)
    active_contract = resolve_intent_contract(intent_contract_path, intent_contract)
    src_abs, tests_abs = safe_resolve_under(repo_real, src), safe_resolve_under(repo_real, tests_dir)
    rel_src = "." if src_abs == repo_real else os.path.relpath(src_abs, repo_real).replace(os.sep, "/")
    rel_tests = "." if tests_abs == repo_real else os.path.relpath(tests_abs, repo_real).replace(os.sep, "/")
    rel_entry = os.path.relpath(safe_resolve_under(repo_real, entry), repo_real).replace(os.sep, "/") if entry else None
    validate_git_ref(base_rev)
    validate_git_ref(head_rev)
    eff_budget = discovery_budget_from_dict(budget)
    effective_policy = resolve_execution_policy(
        policy, run_runtime=run_runtime, run_mutation=run_mutation, synth_tests=synth_tests,
        run_flakiness=run_flakiness, allow_sandboxed_propagation=allow_sandboxed_propagation,
        validate_history=validate_history, open_ended=open_ended,
    )
    is_git = is_git_repo(repo_real)
    limitations = [f"ExecutionPolicy: allow_execution={effective_policy.allow_execution}, sandbox_claim={effective_policy.sandbox_claim}."]
    if not is_git:
        limitations.append("Target directory is not a Git repository; historical analysis skipped.")
    return InvestigationContext(
        repo_root=repo_root, repo_real=repo_real, base_rev=base_rev, head_rev=head_rev,
        rel_src=rel_src, rel_tests=rel_tests, tests_abs=tests_abs, rel_entry=rel_entry,
        run_runtime=run_runtime, run_mutation=run_mutation, synth_tests=synth_tests,
        max_commits=max_commits, bisect_on_regression=bisect_on_regression,
        effective_policy=effective_policy, redaction=RedactionPolicy(), read_only=read_only,
        is_git=is_git, active_contract=active_contract, validated_capsule_out=validated_capsule_out,
        hooks=hooks, extra_limitations=limitations, check_drift=check_drift,
        include_flakiness=include_flakiness, run_flakiness=run_flakiness, include_dependencies=include_dependencies,
        verify_patches=verify_patches, open_ended=open_ended, discovery_budget=eff_budget,
        snapshot_cache=snapshot_cache or GLOBAL_DISCOVERY_CACHE, started_monotonic=time.monotonic(),
        validate_history=validate_history,
    )
