"""Stage 3 Causal Caller Propagation investigation stage (Department A/B/F bridge)."""

from __future__ import annotations

from typing import Any

from tracelens.contracts import _dataclass_to_dict
from tracelens.impact.propagation import _load_repo_revisions, propagate_behavioural_impact
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.investigation.stage_propagation_context import extract_snapshot_runtime_seeds
from tracelens.sandbox import OsSandbox
from tracelens.source.graph_extensions import build_extended_graph_intel
from tracelens.source.snapshot_cache import GLOBAL_DISCOVERY_CACHE


def _merge_stage3_snapshots(ctx: InvestigationContext) -> tuple[dict[str, str], dict[str, str]]:
    """Load or reuse exact `(old_tree, new_tree)` snapshots without substituting working tree."""
    if ctx.full_old_tree and ctx.full_new_tree:
        old_tree, new_tree = dict(ctx.full_old_tree), dict(ctx.full_new_tree)
    else:
        old_tree, new_tree = _load_repo_revisions(
            ctx.repo_real,
            ctx.base_rev if ctx.is_git else None,
            ctx.head_rev if ctx.is_git else None,
            is_git=ctx.is_git,
        )
    if not ctx.is_git or ctx.base_rev == ctx.head_rev:
        for rel, txt in (ctx.old_tree_files or {}).items():
            old_tree[rel.replace("\\", "/")] = txt
        for rel, txt in (ctx.new_tree_files or {}).items():
            new_tree[rel.replace("\\", "/")] = txt
    return old_tree, new_tree


@register_stage("causal_propagation", order=46)
def run_propagation_stage(ctx: InvestigationContext) -> None:
    """Build extended graph intelligence, scope runtime seeds, and trace caller propagation."""
    if ctx.project_graph is None:
        return
    if ctx.extended_graph_intel is None:
        ctx.extended_graph_intel = build_extended_graph_intel(ctx.repo_real, ctx.project_graph)
    const_edits = list((ctx.tree_diff or {}).get("constant_edits") or ())
    if not ctx.semantic_verdicts and not const_edits:
        ctx.propagation_reports = []
        return
    old_tree, new_tree = _merge_stage3_snapshots(ctx)
    new_seeds, old_seeds, seed_conflicts = extract_snapshot_runtime_seeds(ctx, new_tree, old_tree)
    sb = OsSandbox()
    exec_allowed = bool(ctx.effective_policy.allow_execution and ctx.effective_policy.allow_sandboxed_propagation)
    if exec_allowed and not sb.is_available():
        ctx.extra_limitations.append("OS-level sandbox (bwrap) unavailable during Stage 3 propagation; caller replay disabled.")
    reports: Any = propagate_behavioural_impact(
        ctx.repo_real,
        graph=ctx.project_graph,
        ext_intel=ctx.extended_graph_intel,
        semantic_verdicts=ctx.semantic_verdicts,
        semantic_metadata=ctx.semantic_metadata,
        base_rev=ctx.base_rev if ctx.is_git else None,
        head_rev=ctx.head_rev if ctx.is_git else None,
        old_files=old_tree,
        new_files=new_tree,
        sandbox=sb,
        policy=ctx.effective_policy,
        runtime_seeds=new_seeds or None,
        old_runtime_seeds=old_seeds,
        reverse_renames=ctx.reverse_renames,
        seed_conflicts=seed_conflicts or None,
        constant_edits=const_edits,
        budget=ctx.discovery_budget,
        snapshot_cache=ctx.snapshot_cache or GLOBAL_DISCOVERY_CACHE,
    )
    for rep in reports:
        for lim in getattr(rep, "limitations", ()) or ():
            if "DiscoveryBudget" in str(lim) and str(lim) not in ctx.budget_exhausted_notes:
                ctx.budget_exhausted_notes.append(str(lim))
    ctx.propagation_reports = [_dataclass_to_dict(r) for r in reports]
