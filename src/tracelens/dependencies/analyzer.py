"""Offline-safe dependency manifest parsing, usage cross-referencing, diffing, and deprecated API facade (C4)."""

from __future__ import annotations

import os
import subprocess

import tracelens.dependencies.extractors_python  # noqa: F401
from tracelens.contracts import SCHEMA_VERSION, DependencyReport
from tracelens.dependencies.ast_inspector import inspect_source_ast_and_graph, query_local_environment
from tracelens.dependencies.manifest_collectors import (
    collect_manifests_at_revision,
    collect_manifests_from_fs,
)
from tracelens.dependencies.models import DeprecatedApiHit as _DeprecatedApiHit
from tracelens.dependencies.models import ImportOccurrence as _ImportOccurrence
from tracelens.dependencies.models import ParsedSpecEntry as _ParsedSpecEntry
from tracelens.dependencies.models import normalize_package_name
from tracelens.dependencies.pep508 import analyze_spec as _analyze_spec
from tracelens.dependencies.risk_diff import (
    build_dependency_specs,
    build_unused_missing_and_deprecated,
    cross_reference_usage,
    diff_dependency_specs,
)
from tracelens.path_guards import is_git_repo as _is_git_repo
from tracelens.security import RedactionPolicy, safe_resolve_under, validate_git_ref
from tracelens.source.graph import ProjectGraph, build_project_graph

__all__ = [
    "_DeprecatedApiHit",
    "_ImportOccurrence",
    "_ParsedSpecEntry",
    "_analyze_spec",
    "_is_git_repo",
    "analyze_dependencies",
    "normalize_package_name",
]


def _git_rev_exists(repo_real: str, rev: str) -> bool:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_real, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"],
            capture_output=True, text=True, timeout=5, shell=False, check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _git_list_root_files(repo_real: str, rev: str) -> list[str]:
    try:
        proc = subprocess.run(
            ["git", "-C", repo_real, "ls-tree", "--name-only", rev, "--"],
            capture_output=True, text=True, timeout=5, shell=False, check=False,
        )
        return [line.strip() for line in proc.stdout.splitlines() if line.strip()] if proc.returncode == 0 else []
    except (OSError, subprocess.SubprocessError):
        return []


def _collect_internal_tops(graph: ProjectGraph, src_rel: str) -> set[str]:
    internal_tops = {sym_q.split(".", 1)[0] for sym_q, s in graph.symbols.items() if s.kind == "module"}
    for sym_info in graph.symbols.values():
        norm_f = sym_info.file.replace("\\", "/").lstrip("./")
        if src_rel != "." and norm_f.startswith(src_rel + "/"):
            sub_f = norm_f[len(src_rel) + 1 :]
            internal_tops.add(sub_f.split("/", 1)[0] if "/" in sub_f else sub_f[:-3] if sub_f.endswith(".py") else sub_f)
        if norm_f.startswith("src/"):
            norm_f = norm_f[4:]
        internal_tops.add(norm_f.split("/", 1)[0] if "/" in norm_f else norm_f[:-3] if norm_f.endswith(".py") else norm_f)
    return internal_tops


def _resolve_git_manifests(
    project_real: str, base_rev: str | None, head_rev: str | None,
    wt_entries: list[_ParsedSpecEntry], wt_self_names: set[str], wt_manifest_files: set[str], limitations: list[str],
) -> tuple[bool, list[_ParsedSpecEntry], list[_ParsedSpecEntry], set[str]]:
    base_entries: list[_ParsedSpecEntry] = []
    head_entries = wt_entries
    self_names = set(wt_self_names)
    if base_rev is None:
        return False, base_entries, head_entries, self_names
    if not _is_git_repo(project_real):
        limitations.append("Project directory is not a git repository; skipped revision dependency diffing.")
        return False, base_entries, head_entries, self_names
    if not _git_rev_exists(project_real, base_rev):
        limitations.append(f"Base revision '{base_rev}' is unavailable in git repository; skipped revision dependency diffing.")
        return False, base_entries, head_entries, self_names
    if head_rev is not None and not _git_rev_exists(project_real, head_rev):
        limitations.append(f"Head revision '{head_rev}' is unavailable in git repository; skipped revision dependency diffing.")
        return False, base_entries, head_entries, self_names
    base_entries, b_self = collect_manifests_at_revision(project_real, base_rev, wt_manifest_files, _git_list_root_files, limitations)
    self_names.update(b_self)
    if head_rev is not None:
        head_entries, h_self = collect_manifests_at_revision(project_real, head_rev, wt_manifest_files, _git_list_root_files, limitations)
        self_names.update(h_self)
    return True, base_entries, head_entries, self_names


def _validate_analyze_inputs(project_dir: str, base_rev: str | None, head_rev: str | None, src: str, limitations: list[str]) -> tuple[str, str]:
    project_real = os.path.realpath(project_dir)
    if not os.path.isdir(project_real):
        raise FileNotFoundError(f"Project directory not found: {project_dir}")
    src_abs = safe_resolve_under(project_real, src)
    src_rel = os.path.relpath(src_abs, project_real).replace(os.sep, "/") or "."
    if base_rev is not None:
        validate_git_ref(base_rev)
    if head_rev is not None:
        validate_git_ref(head_rev)
    if src_rel != "." and not os.path.isdir(src_abs):
        limitations.append(f"Source directory '{src}' does not exist under project root.")
    return project_real, src_rel


def analyze_dependencies(
    project_dir: str,
    base_rev: str | None = None,
    head_rev: str | None = None,
    src: str = ".",
) -> DependencyReport:
    """Perform offline-safe dependency manifest, import usage, diff, and deprecated-API analysis."""
    policy, limitations = RedactionPolicy(), []
    project_real, src_rel = _validate_analyze_inputs(project_dir, base_rev, head_rev, src, limitations)
    installed_versions, import_to_dists = query_local_environment()
    wt_entries, wt_self_names, wt_manifest_files = collect_manifests_from_fs(project_real, limitations)
    can_diff, base_entries, head_entries, self_names = _resolve_git_manifests(
        project_real, base_rev, head_rev, wt_entries, wt_self_names, wt_manifest_files, limitations,
    )
    graph = build_project_graph(project_real)
    occurrences, deprecated_hits = inspect_source_ast_and_graph(
        project_real, src_rel, graph, _collect_internal_tops(graph, src_rel), limitations,
    )
    dep_specs, declared_by_norm = build_dependency_specs(head_entries, installed_versions)
    pkg_usage, missing_imports = cross_reference_usage(occurrences, import_to_dists, self_names, declared_by_norm)
    unused_or_missing, findings = build_unused_missing_and_deprecated(
        declared_by_norm, pkg_usage, missing_imports, deprecated_hits, policy,
    )
    if can_diff and base_rev is not None:
        findings.extend(diff_dependency_specs(base_entries, head_entries, pkg_usage, base_rev, head_rev or "working tree"))
    return DependencyReport(
        project_dir=project_real, dependencies=tuple(dep_specs), findings=tuple(findings),
        unused_or_missing=tuple(unused_or_missing), offline_mode=True,
        limitations=tuple(policy.redact_text(lim) for lim in dict.fromkeys(limitations)), schema_version=SCHEMA_VERSION,
    )
