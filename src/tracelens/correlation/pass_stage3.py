"""Registered correlation pass for Stage 3 causal propagation and root-cause groups."""

from __future__ import annotations

from typing import Any

from tracelens.contracts import (
    CallerRelationshipKind,
    EpistemicStatus,
    EvidenceNode,
    PropagationEpistemic,
)
from tracelens.correlation.graph_models import GraphBuildContext
from tracelens.correlation.graph_utils import (
    _as_dict,
    _ev_id,
    _norm_file,
    _symbols_match,
    redact_preserving_schema,
)
from tracelens.correlation.registry import register_correlation_pass


def _epistemic_for_impact(imp: dict[str, Any]) -> tuple[EpistemicStatus, str, tuple[str, ...]]:
    rel = str(imp.get("relationship", ""))
    pstat = str(imp.get("propagation_status", ""))
    unc: list[str] = []
    if imp.get("unaffected_scope"):
        unc.append(str(imp["unaffected_scope"]))
    if imp.get("uncertainty"):
        unc.append(str(imp["uncertainty"]))
    if pstat == PropagationEpistemic.PROVEN.value:
        return EpistemicStatus.SOLVER_DERIVED, "high", tuple(unc or ["Scoped formal proof within modelled domain only."])
    if rel == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value and pstat == PropagationEpistemic.EXPERIMENTALLY_OBSERVED.value:
        return EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", tuple(unc)
    if rel == CallerRelationshipKind.ACTUAL_INVOCATION.value and pstat == PropagationEpistemic.EXPERIMENTALLY_OBSERVED.value:
        return EpistemicStatus.INDEPENDENTLY_VERIFIED, "medium", tuple(unc)
    if pstat in (PropagationEpistemic.UNSUPPORTED.value, PropagationEpistemic.UNKNOWN.value):
        return EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", tuple(unc or ["Sandbox or replay incomplete."])
    return EpistemicStatus.HYPOTHESIS, ("medium" if rel == CallerRelationshipKind.POSSIBLE_INVOCATION.value else "low"), tuple(unc)


def _find_root_node(ctx: GraphBuildContext, root_file: str, root_sym: str) -> EvidenceNode | None:
    nf = _norm_file(root_file)
    for sn in ctx.semantic_nodes:
        if _norm_file(sn.file) == nf and _symbols_match(sn.symbol, root_sym, allow_method_co_name=True):
            return sn
    for qn, sym_n in ctx.source_symbol_nodes.items():
        if _norm_file(sym_n.file) == nf and _symbols_match(qn, root_sym, allow_method_co_name=True):
            return sym_n
    return None


def _emit_propagation_nodes(ctx: GraphBuildContext) -> dict[str, list[str]]:
    prop_ids_by_root: dict[str, list[str]] = {}
    for r_idx, raw_rep in enumerate(ctx.propagation_reports or ()):
        rep = raw_rep if isinstance(raw_rep, dict) else _as_dict(raw_rep)
        rf, rsym = str(rep.get("root_file") or ""), str(rep.get("root_symbol") or "")
        root_node = _find_root_node(ctx, rf, rsym)
        for c_idx, imp in enumerate(rep.get("caller_impacts") or ()):
            csym, rel = str(imp.get("caller_symbol") or ""), str(imp.get("relationship") or "")
            cf = _norm_file(imp.get("caller_file"))
            epi, conf, unc = _epistemic_for_impact(imp)
            pid = _ev_id("F", {"kind": "caller_propagation", "r_idx": r_idx, "c_idx": c_idx, "root": rsym, "caller": csym})
            node = ctx.add_node(
                EvidenceNode(
                    evidence_id=pid, department="F", epistemic_status=epi, kind="caller_propagation",
                    title=f"Propagation [{rel}]: {csym}",
                    summary=ctx.policy.redact_text(f"{rsym} -> {csym} (hop {imp.get('hop_distance', '?')}, {imp.get('propagation_status', '?')})"),
                    file=cf, lineno=imp.get("caller_lineno"), symbol=csym, confidence=conf, uncertainty=unc,
                    payload=redact_preserving_schema({**imp, "root_symbol": rsym, "root_file": rf}, ctx.policy),
                )
            )
            prop_ids_by_root.setdefault(rsym, []).append(node.evidence_id)
            if root_node is not None:
                edge_rel = "absorbed_by" if rel == CallerRelationshipKind.ACTUAL_INVOCATION.value else "propagates_to"
                ctx.add_edge(root_node.evidence_id, node.evidence_id, edge_rel, f"{rsym} -> {csym} ({rel})", (root_node.evidence_id, node.evidence_id))
            for qn, sym_n in ctx.source_symbol_nodes.items():
                if _norm_file(sym_n.file) == cf and _symbols_match(qn, csym, allow_method_co_name=True):
                    ctx.add_edge(node.evidence_id, sym_n.evidence_id, "impacts_symbol", f"Propagation -> Symbol: {csym}", (node.evidence_id, sym_n.evidence_id))
    return prop_ids_by_root


@register_correlation_pass("causal_propagation", order=65)
def run_stage3_propagation_pass(ctx: GraphBuildContext) -> None:
    """Populate caller_propagation and root_cause_group nodes and provenance edges."""
    prop_ids_by_root = _emit_propagation_nodes(ctx)
    for g_idx, raw_g in enumerate(ctx.root_cause_groups or ()):
        gd = raw_g if isinstance(raw_g, dict) else _as_dict(raw_g)
        rf, rsym = str(gd.get("root_file") or ""), str(gd.get("root_symbol") or "")
        gid = _ev_id("F", {"kind": "root_cause_group", "idx": g_idx, "group_id": gd.get("group_id"), "root_symbol": rsym})
        gnode = ctx.add_node(
            EvidenceNode(
                evidence_id=gid, department="F", epistemic_status=EpistemicStatus.CORRELATED,
                kind="root_cause_group", title=f"RootCauseGroup [{gd.get('severity', 'medium')}]: {rsym}",
                summary=ctx.policy.redact_text(str(gd.get("what_changed") or rsym)),
                file=_norm_file(rf), lineno=gd.get("root_lineno"), symbol=rsym, confidence="high",
                uncertainty=tuple(str(u) for u in (gd.get("uncertainties") or ())),
                payload=redact_preserving_schema(gd, ctx.policy),
            )
        )
        root_node = _find_root_node(ctx, rf, rsym)
        if root_node is not None:
            ctx.add_edge(gnode.evidence_id, root_node.evidence_id, "root_cause_of", f"RootCauseGroup -> {rsym}", (gnode.evidence_id, root_node.evidence_id))
        for pid in prop_ids_by_root.get(rsym, ()):
            ctx.add_edge(gnode.evidence_id, pid, "groups_symptom", f"RootCauseGroup -> caller symptom ({rsym})", (gnode.evidence_id, pid))
