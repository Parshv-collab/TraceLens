"""Department A (Source & Change Intelligence) stage for the investigation pipeline."""

from __future__ import annotations

import dataclasses
import os

from tracelens.investigation.models import read_text_safe
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.source.ast_diff import diff_source_trees
from tracelens.source.cache import discover_project_incremental
from tracelens.source.discovery import discover_project
from tracelens.source.git_scope import changed_lines, changed_renames, get_file_at_revision
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.graph import build_project_graph, compute_change_impact
from tracelens.source.snapshot_cache import GLOBAL_DISCOVERY_CACHE


def _scope_git_changes(ctx: InvestigationContext) -> None:
    if not ctx.is_git:
        return
    try:
        head_arg = ctx.head_rev if ctx.base_rev != ctx.head_rev else None
        ctx.renames = changed_renames(ctx.repo_real, base=ctx.base_rev, head=head_arg, src=ctx.rel_src)
        ctx.changed_map = changed_lines(
            ctx.repo_real,
            base=ctx.base_rev,
            src=ctx.rel_src,
            head=head_arg,
            include_deletions=True,
            detect_renames=True,
        )
    except RuntimeError as exc:
        ctx.extra_limitations.append(f"Git diff scoping unavailable ({exc}).")
        ctx.changed_map = {}
        ctx.renames = {}


def _discover_project_state(ctx: InvestigationContext) -> None:
    discover_inc = ctx.hooks.get("discover_project_incremental", discover_project_incremental)
    discover_plain = ctx.hooks.get("discover_project", discover_project)
    if ctx.read_only:
        sc = discover_plain(ctx.repo_real, changed_map=ctx.changed_map or None)
    else:
        try:
            sc = discover_inc(ctx.repo_real, changed_map=ctx.changed_map or None)
        except (OSError, PermissionError, ValueError):
            ctx.extra_limitations.append(
                "Source index cache not writable; fell back to non-persistent discovery."
            )
            sc = discover_plain(ctx.repo_real, changed_map=ctx.changed_map or None)
    ctx.source_change = dataclasses.replace(sc, base_rev=ctx.base_rev, head_rev=ctx.head_rev)


def _build_tree_diff(ctx: InvestigationContext) -> None:
    ctx.reverse_renames = {v: k for k, v in ctx.renames.items()}
    if ctx.is_git and ctx.changed_map:
        for rel_p in sorted(ctx.changed_map):
            old_p = ctx.reverse_renames.get(rel_p, rel_p)
            o_txt = get_file_at_revision(ctx.repo_real, ctx.base_rev, old_p)
            if o_txt is not None:
                ctx.old_tree_files[old_p] = o_txt
            n_txt = (
                get_file_at_revision(ctx.repo_real, ctx.head_rev, rel_p)
                if ctx.base_rev != ctx.head_rev
                else read_text_safe(os.path.join(ctx.repo_real, rel_p))
            )
            if n_txt is not None:
                ctx.new_tree_files[rel_p] = n_txt
    if ctx.old_tree_files or ctx.new_tree_files:
        ctx.tree_diff = diff_source_trees(ctx.old_tree_files, ctx.new_tree_files)
    try:
        ctx.full_old_tree, ctx.full_new_tree = load_revision_trees(
            ctx.repo_real, ctx.base_rev, ctx.head_rev, is_git=ctx.is_git,
        )
    except (RuntimeError, ValueError, OSError):
        ctx.full_old_tree, ctx.full_new_tree = dict(ctx.old_tree_files), dict(ctx.new_tree_files)


@register_stage("source_and_change", order=10)
def run_source_stage(ctx: InvestigationContext) -> None:
    """Execute Department A: git scoping, discovery, tree diff, project graph, and impact."""
    _scope_git_changes(ctx)
    _discover_project_state(ctx)
    _build_tree_diff(ctx)
    cache = ctx.snapshot_cache or GLOBAL_DISCOVERY_CACHE
    ctx.snapshot_cache = cache
    if ctx.full_new_tree and ctx.is_git and ctx.base_rev != ctx.head_rev:
        bundle = cache.get_or_build(ctx.repo_real, ctx.full_new_tree)
        ctx.project_graph = bundle.graph
        ctx.extended_graph_intel = bundle.ext_intel
    else:
        ctx.project_graph = build_project_graph(ctx.repo_real)
        if ctx.full_new_tree:
            bundle = cache.get_or_build(ctx.repo_real, ctx.full_new_tree, prebuilt_graph=ctx.project_graph)
            ctx.extended_graph_intel = bundle.ext_intel
    changed_sym_hints: list[str] = []
    for ed in ctx.tree_diff.get("edits", ()):
        if ed.get("edit_kind") in ("body_modified", "signature_changed", "renamed", "added", "removed"):
            sym_cand = ed.get("symbol_new") or ed.get("symbol_old")
            if sym_cand:
                changed_sym_hints.append(str(sym_cand))
    ctx.impact = compute_change_impact(
        ctx.project_graph,
        ctx.changed_map,
        changed_symbols=tuple(dict.fromkeys(changed_sym_hints)),
    )
