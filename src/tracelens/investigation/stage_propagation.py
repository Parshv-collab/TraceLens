"""Stage 3 Causal Caller Propagation investigation stage (Department A/B/F bridge)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from tracelens.contracts import _dataclass_to_dict
from tracelens.correlation.graph import _norm_file
from tracelens.impact.propagation import _load_repo_revisions, propagate_behavioural_impact
from tracelens.investigation.pipeline import InvestigationContext, register_stage
from tracelens.sandbox import OsSandbox
from tracelens.source.graph_extensions import build_extended_graph_intel


def _merge_stage3_snapshots(ctx: InvestigationContext) -> tuple[dict[str, str], dict[str, str]]:
    """Load complete repo revisions overlaid with Stage A changed files for fail-closed snapshots."""
    if ctx.is_git:
        old_tree, new_tree = _load_repo_revisions(ctx.repo_real, ctx.base_rev, ctx.head_rev)
    else:
        old_tree, new_tree = _load_repo_revisions(ctx.repo_real, None, None)
    for rel, txt in (ctx.old_tree_files or {}).items():
        old_tree[rel.replace("\\", "/")] = txt
    for rel, txt in (ctx.new_tree_files or {}).items():
        new_tree[rel.replace("\\", "/")] = txt
    if ctx.project_graph is not None:
        for sinfo in ctx.project_graph.symbols.values():
            nf = _norm_file(sinfo.file)
            if nf and nf not in new_tree:
                full = os.path.join(ctx.repo_real, nf)
                if os.path.isfile(full):
                    txt = Path(full).read_text(encoding="utf-8", errors="replace")
                    new_tree[nf] = txt
                    old_tree.setdefault(nf, txt)
    return old_tree, new_tree


@register_stage("causal_propagation", order=45)
def run_propagation_stage(ctx: InvestigationContext) -> None:
    """Build extended graph intelligence and trace caller propagation via fail-closed OsSandbox."""
    if ctx.project_graph is None:
        return
    ctx.extended_graph_intel = build_extended_graph_intel(ctx.repo_real, ctx.project_graph)
    if not ctx.semantic_verdicts:
        ctx.propagation_reports = []
        return
    old_tree, new_tree = _merge_stage3_snapshots(ctx)
    sb = OsSandbox()
    if not sb.is_available():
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
    )
    ctx.propagation_reports = [_dataclass_to_dict(r) for r in reports]
