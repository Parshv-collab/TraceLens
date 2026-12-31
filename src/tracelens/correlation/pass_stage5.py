"""Registered correlation pass for Stage 5 historical bug validation."""

from __future__ import annotations

from typing import Any

from tracelens.contracts import EpistemicStatus, EvidenceNode
from tracelens.correlation.graph_models import GraphBuildContext
from tracelens.correlation.graph_utils import _as_dict, _ev_id, _norm_file, redact_preserving_schema
from tracelens.correlation.registry import register_correlation_pass


def _epistemic_for_hist_verdict(cls_name: str) -> tuple[EpistemicStatus, str]:
    if cls_name == "VALIDATED_HISTORICAL_FIX":
        return EpistemicStatus.INDEPENDENTLY_VERIFIED, "high"
    if cls_name == "PARTIALLY_VALIDATED":
        return EpistemicStatus.INDEPENDENTLY_VERIFIED, "medium"
    if cls_name == "FIX_NOT_CONFIRMED":
        return EpistemicStatus.INDEPENDENTLY_VERIFIED, "medium"
    return EpistemicStatus.UNKNOWN_UNSUPPORTED, "low"


def _epistemic_for_hist_intent(intent_kind: str) -> tuple[EpistemicStatus, str]:
    if intent_kind == "DOCUMENTED_INTENT":
        return EpistemicStatus.HYPOTHESIS, "medium"
    if intent_kind == "INFERRED_INTENT":
        return EpistemicStatus.HYPOTHESIS, "low"
    return EpistemicStatus.UNKNOWN_UNSUPPORTED, "low"


def _emit_single_validation(ctx: GraphBuildContext, idx: int, raw: Any) -> None:
    item = raw if isinstance(raw, dict) else _as_dict(raw)
    sha = str(item.get("commit_sha") or "")
    fp = _norm_file(item.get("file_path"))
    fn = str(item.get("func_name") or "?")
    cls_name = str(item.get("classification") or "HISTORICAL_ANALYSIS_UNSUPPORTED")
    intent = item.get("intent_record") if isinstance(item.get("intent_record"), dict) else None
    lims = tuple(ctx.policy.redact_text(str(x)) for x in (item.get("limitations") or ()))

    ver_epi, ver_conf = _epistemic_for_hist_verdict(cls_name)
    ver_id = _ev_id("E", {"kind": "historical_fix_verification", "idx": idx, "sha": sha, "fn": fn})
    ver_node = ctx.add_node(
        EvidenceNode(
            evidence_id=ver_id,
            department="E",
            epistemic_status=ver_epi,
            kind="historical_fix_verification",
            title=f"Historical Validation [{cls_name}]: {fn}",
            summary=ctx.policy.redact_text(str(item.get("evidence_summary") or cls_name)),
            file=fp,
            symbol=fn,
            confidence=ver_conf,
            uncertainty=lims,
            payload=redact_preserving_schema(item, ctx.policy),
        )
    )

    if intent is not None:
        ikind = str(intent.get("intent_kind") or "UNKNOWN_INTENT")
        int_epi, int_conf = _epistemic_for_hist_intent(ikind)
        int_id = _ev_id("E", {"kind": "historical_intent", "idx": idx, "sha": sha, "fn": fn})
        int_node = ctx.add_node(
            EvidenceNode(
                evidence_id=int_id,
                department="E",
                epistemic_status=int_epi,
                kind="historical_intent",
                title=f"Historical Intent [{ikind}]: {fn}",
                summary=ctx.policy.redact_text(str(intent.get("intent_explanation") or ikind)),
                file=fp,
                symbol=fn,
                confidence=int_conf,
                uncertainty=tuple(ctx.policy.redact_text(str(x)) for x in (intent.get("limitations") or ())),
                payload=redact_preserving_schema(intent, ctx.policy),
            )
        )
        if cls_name == "FIX_NOT_CONFIRMED" and ikind == "DOCUMENTED_INTENT":
            ctx.add_edge(int_node.evidence_id, ver_node.evidence_id, "CONTRADICTS", "Claimed historical fix not confirmed by execution.", (int_node.evidence_id, ver_node.evidence_id))
        else:
            ctx.add_edge(int_node.evidence_id, ver_node.evidence_id, "EXPLAINS", f"Intent ({ikind}) -> Validation ({cls_name})", (int_node.evidence_id, ver_node.evidence_id))

    for obs_kind, obs_key in (("historical_observation_pre", "pre_fix_observations"), ("historical_observation_post", "post_fix_observations")):
        obs_list = item.get(obs_key) or ()
        if obs_list:
            first_obs = obs_list[0] if isinstance(obs_list[0], dict) else _as_dict(obs_list[0])
            oid = _ev_id("E", {"kind": obs_kind, "idx": idx, "sha": sha, "fn": fn})
            onode = ctx.add_node(
                EvidenceNode(
                    evidence_id=oid,
                    department="E",
                    epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED if first_obs.get("executed") else EpistemicStatus.UNKNOWN_UNSUPPORTED,
                    kind=obs_kind,
                    title=f"{'Pre-fix' if 'pre' in obs_kind else 'Post-fix'} observation: {fn}",
                    summary=ctx.policy.redact_text(str(first_obs.get("return_repr") or first_obs.get("exception_type") or "unexecuted")),
                    file=fp,
                    symbol=fn,
                    confidence="medium",
                    payload=redact_preserving_schema(first_obs, ctx.policy),
                )
            )
            ctx.add_edge(ver_node.evidence_id, onode.evidence_id, "VERIFIED_BY", f"{cls_name} -> {obs_kind}", (ver_node.evidence_id, onode.evidence_id))


@register_correlation_pass("stage5_historical_validation", order=70)
def emit_stage5_historical_nodes(ctx: GraphBuildContext) -> None:
    """Emit Stage 5 historical intent, observation, and validation nodes into EvidenceGraph."""
    for idx, raw in enumerate(ctx.historical_validations or ()):
        _emit_single_validation(ctx, idx, raw)
