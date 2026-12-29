"""Filesystem and Git-revision manifest collectors for dependency intelligence."""

from __future__ import annotations

import os
import pathlib
import posixpath
from typing import Callable

from tracelens.dependencies.models import ManifestContext, ParsedSpecEntry
from tracelens.dependencies.registry import run_extractors
from tracelens.security import safe_resolve_under, validate_rel_path
from tracelens.source.git_scope import get_file_at_revision


def _make_fs_read_include(project_real: str, limitations: list[str]) -> Callable[[str, str], tuple[str, str, str] | None]:
    def _read_inc(parent_rel: str, inc_target: str) -> tuple[str, str, str] | None:
        if "\x00" in inc_target or not inc_target:
            return None
        cand = inc_target if os.path.isabs(inc_target) else os.path.join(os.path.dirname(os.path.join(project_real, parent_rel)), inc_target)
        try:
            resolved = safe_resolve_under(project_real, cand)
        except ValueError:
            limitations.append(f"Blocked requirement include '{inc_target}' in '{parent_rel}' escaping project root.")
            return None
        if not os.path.isfile(resolved):
            limitations.append(f"Requirement include '{inc_target}' referenced from '{parent_rel}' not found.")
            return None
        rel_disp = os.path.relpath(resolved, project_real).replace(os.sep, "/")
        try:
            return resolved, rel_disp, pathlib.Path(resolved).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            limitations.append(f"Failed to read requirement include '{rel_disp}': {exc}")
            return None

    return _read_inc


def collect_manifests_from_fs(project_real: str, limitations: list[str]) -> tuple[list[ParsedSpecEntry], set[str], set[str]]:
    """Collect and parse manifests from the working directory safely."""
    def _read_file(rel: str) -> str | None:
        try:
            abs_p = safe_resolve_under(project_real, rel)
            return pathlib.Path(abs_p).read_text(encoding="utf-8", errors="replace") if os.path.isfile(abs_p) else None
        except (ValueError, OSError) as exc:
            limitations.append(f"Skipped or failed to read '{rel}': {exc}")
            return None

    def _resolve_req_key(rel: str) -> str | None:
        try:
            abs_p = safe_resolve_under(project_real, rel)
            return abs_p if os.path.isfile(abs_p) else None
        except ValueError as exc:
            limitations.append(f"Skipped unsafe requirement file '{rel}': {exc}")
            return None

    try:
        root_files = set(os.listdir(project_real))
    except OSError:
        root_files = set()
    ctx = ManifestContext(
        root_files=root_files, extra_candidates=set(), read_file=_read_file,
        read_include=_make_fs_read_include(project_real, limitations), resolve_req_key=_resolve_req_key,
        limitations=limitations, entries=[], self_names=set(), manifest_files=set(),
    )
    run_extractors(ctx)
    return ctx.entries, ctx.self_names, ctx.manifest_files


def collect_manifests_at_revision(
    repo_real: str, rev: str, extra_candidates: set[str], list_root_fn: Callable[[str, str], list[str]], limitations: list[str]
) -> tuple[list[ParsedSpecEntry], set[str]]:
    """Collect and parse manifests at a git revision via get_file_at_revision()."""
    def _read_inc(parent_rel: str, inc_target: str) -> tuple[str, str, str] | None:
        if not inc_target or "\x00" in inc_target:
            return None
        joined = posixpath.normpath(posixpath.join(posixpath.dirname(parent_rel.replace("\\", "/")), inc_target.replace("\\", "/")))
        try:
            clean_rel = validate_rel_path(joined)
        except ValueError:
            limitations.append(f"Blocked requirement include '{inc_target}' in '{parent_rel}' at {rev} escaping repo root.")
            return None
        txt = get_file_at_revision(repo_real, rev, clean_rel)
        return (clean_rel, clean_rel, txt) if txt is not None else None

    ctx = ManifestContext(
        root_files=set(list_root_fn(repo_real, rev)), extra_candidates=extra_candidates,
        read_file=lambda rel: get_file_at_revision(repo_real, rev, rel),
        read_include=_read_inc, resolve_req_key=lambda rel: rel,
        limitations=limitations, entries=[], self_names=set(), manifest_files=set(),
    )
    run_extractors(ctx)
    return ctx.entries, ctx.self_names
