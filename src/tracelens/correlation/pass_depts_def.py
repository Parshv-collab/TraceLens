"""Registered correlation passes for Departments D, E, and F."""

from __future__ import annotations

from tracelens.contracts import EpistemicStatus, EvidenceNode, MutantStatus, VerdictStatus
from tracelens.correlation.graph_models import GraphBuildContext
from tracelens.correlation.graph_utils import _as_dict, _ev_id, _norm_file, redact_preserving_schema
from tracelens.correlation.registry import register_correlation_pass


def _find_enclosing_symbol(ctx: GraphBuildContext, mf: str, lineno: int) -> str | None:
    for sp_n in ctx.source_span_nodes:
        end_ln = (sp_n.payload or {}).get("end_lineno")
        if _norm_file(sp_n.file) == mf and sp_n.lineno is not None and isinstance(end_ln, int) and sp_n.lineno <= lineno <= end_ln:
            return sp_n.symbol
    enc_sym: str | None = None
    for qn, sn in ctx.source_symbol_nodes.items():
        end_ln = (sn.payload or {}).get("end_lineno")
        if _norm_file(sn.file) == mf and sn.lineno is not None and isinstance(end_ln, int) and sn.lineno <= lineno <= end_ln:
            if "." not in qn.split(":", 1)[-1]:
                return qn
            enc_sym = qn
    return enc_sym


@register_correlation_pass("dept_d_mutation", order=40)
def run_dept_d_pass(ctx: GraphBuildContext) -> None:
    """Populate Department D mutation result nodes."""
    for idx, mr in enumerate(ctx.mutation_results or ()):
        mf = _norm_file(mr.site.file) or mr.site.file
        enc_sym = _find_enclosing_symbol(ctx, mf, mr.site.lineno)
        sv = mr.semantic_verdict
        sv_witness = redact_preserving_schema(sv.verified_witness, ctx.policy) if sv and sv.verified_witness is not None else None
        if mr.status == MutantStatus.KILLED:
            epi, conf, unc_m = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
        elif mr.status == MutantStatus.EQUIVALENT:
            epi, conf, unc_m = EpistemicStatus.SOLVER_DERIVED, "high", ((mr.equivalent_reason,) if mr.equivalent_reason else ())
        elif mr.status == MutantStatus.SURVIVED:
            if sv and sv.status == VerdictStatus.DIFFERENT and sv_witness is not None:
                epi, conf, unc_m = EpistemicStatus.RECOMMENDATION, "high", ()
            else:
                epi, conf, unc_m = EpistemicStatus.HYPOTHESIS, "medium", ("Surviving mutant without EQUIVALENT proof may be a test gap or an equivalent mutant.",)
        else:
            epi, conf, unc_m = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (mr.detail or f"Mutant status is {mr.status.value}.",)
        mid = str(mr.evidence_id or _ev_id("D", {"idx": idx, "file": mf, "lineno": mr.site.lineno, "kind": mr.site.kind, "mut": mr.mut_src_segment}))
        mn = ctx.add_node(
            EvidenceNode(
                evidence_id=mid, department="D", epistemic_status=epi, kind="mutation_result",
                title=f"Mutant {mr.status.value} ({mf}:{mr.site.lineno})",
                summary=ctx.policy.redact_text(mr.explanation or f"{mf}:{mr.site.lineno} '{mr.site.orig_src}' -> '{mr.mut_src_segment}' [{mr.status.value}]"),
                file=mf, lineno=mr.site.lineno, symbol=enc_sym, confidence=conf, uncertainty=unc_m,
                payload=redact_preserving_schema({"mutant_status": mr.status.value, "orig_src": mr.site.orig_src, "mut_src_segment": mr.mut_src_segment, "semantic_status": sv.status.value if sv else None, "semantic_evidence_id": sv.evidence_id if sv else None, "verified_witness": sv_witness}, ctx.policy),
            )
        )
        ctx.mutation_nodes.append(mn)


def _add_history_diff_nodes(ctx: GraphBuildContext) -> None:
    if ctx.historical_analysis is None:
        return
    hist_clean = redact_preserving_schema(ctx.historical_analysis, ctx.policy)
    head_sha = (hist_clean.get("head_metadata") or {}).get("sha")
    for idx, ed in enumerate(hist_clean.get("expression_diffs", ()) or ()):
        hf, hsym = _norm_file(ed.get("file")), ed.get("symbol_new") or ed.get("symbol_old") or ed.get("context")
        hln = ed.get("lineno_new") or ed.get("lineno_old")
        verdict_d, cls, diff_ok = ed.get("verdict") or {}, str(ed.get("classification", "unverified_change")), bool(ed.get("diff_verified"))
        sha = (ed.get("commit_metadata") or {}).get("sha") or head_sha
        if cls == "behavioural_change_verified" and verdict_d.get("verified_witness") is not None:
            epi, conf, unc_h = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
        elif cls == "equivalent_refactor":
            epi, conf, unc_h = EpistemicStatus.SOLVER_DERIVED, ("high" if diff_ok else "medium"), (() if diff_ok else ("Diff verification flag not confirmed.",))
        elif verdict_d.get("status") in (VerdictStatus.UNKNOWN.value, VerdictStatus.UNSUPPORTED.value, VerdictStatus.ERROR.value):
            epi, conf, unc_h = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (str(verdict_d.get("reason", "Unverified historical change")),)
        else:
            epi, conf, unc_h = EpistemicStatus.HYPOTHESIS, "low", ("Behavioural change not independently verified against diff & replay.",)
        hid = _ev_id("E", {"kind": "history_diff", "idx": idx, "file": hf, "ctx": ed.get("context"), "sha": sha})
        ctx.history_nodes.append(
            ctx.add_node(
                EvidenceNode(
                    evidence_id=hid, department="E", epistemic_status=epi, kind="history_diff",
                    title=f"History {cls}: {ed.get('context', '')}",
                    summary=ctx.policy.redact_text(f"{hf}:{hln or '?'} ({ed.get('context', '')}) -> {cls}"),
                    file=hf, lineno=int(hln) if isinstance(hln, int) else None, symbol=hsym, commit=sha,
                    confidence=conf, uncertainty=unc_h,
                    payload={"classification": cls, "verdict_status": verdict_d.get("status"), "verified_witness": verdict_d.get("verified_witness"), "diff_verified": diff_ok},
                )
            )
        )


def _add_evolution_and_bisect_nodes(ctx: GraphBuildContext) -> None:
    for tl_idx, raw_tl in enumerate(ctx.evolution_timelines or ()):
        tld = redact_preserving_schema(_as_dict(raw_tl), ctx.policy)
        tl_file = _norm_file(tld.get("file"))
        for st_idx, st in enumerate(tld.get("steps", ()) or ()):
            std = _as_dict(st)
            sha, sf = std.get("commit"), _norm_file(std.get("file_new") or std.get("file_old")) or tl_file
            ssym, cls, vd, witness = std.get("symbol_new") or std.get("symbol_old") or tld.get("symbol"), str(std.get("classification", "unverified_change")), std.get("verdict") or {}, std.get("verified_witness")
            if cls == "behavioural_change_verified" and witness is not None:
                epi, conf, unc_e = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
            elif cls == "equivalent_refactor":
                epi, conf, unc_e = EpistemicStatus.SOLVER_DERIVED, "high", ()
            elif cls == "added_or_deleted":
                epi, conf, unc_e = EpistemicStatus.DIRECTLY_OBSERVED, "high", ()
            else:
                epi, conf, unc_e = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (str(vd.get("reason", "Step unverified")),)
            eid = _ev_id("E", {"kind": "evolution_step", "tl": tl_idx, "st": st_idx, "commit": sha, "sym": ssym})
            ctx.history_nodes.append(
                ctx.add_node(EvidenceNode(evidence_id=eid, department="E", epistemic_status=epi, kind="evolution_step", title=f"Evolution {ssym} ({cls})", summary=ctx.policy.redact_text(f"{sf}:{ssym} at {str(sha)[:8]} -> {cls}"), file=sf, symbol=ssym, commit=sha, confidence=conf, uncertainty=unc_e, payload={"classification": cls, "verdict_status": vd.get("status"), "verified_witness": witness}))
            )
    if ctx.bisect_result is None:
        return
    bd = redact_preserving_schema(_as_dict(ctx.bisect_result), ctx.policy)
    bf, bsym, bad_c, snap_ok, amb = _norm_file(bd.get("file")), bd.get("function_name"), bd.get("first_bad_commit"), bool(bd.get("witness_snapshot_verified")), tuple(bd.get("ambiguous_commits") or ())
    epi, conf = (EpistemicStatus.INDEPENDENTLY_VERIFIED, "high" if not amb else "medium") if (bad_c and snap_ok) else ((EpistemicStatus.CORRELATED, "medium") if bad_c else (EpistemicStatus.UNKNOWN_UNSUPPORTED, "low"))
    unc_b = (f"Ambiguous commit(s) encountered: {', '.join(str(c)[:8] for c in amb)}",) if amb else ()
    bid = _ev_id("E", {"kind": "bisect_result", "file": bf, "fn": bsym, "bad": bad_c})
    ctx.history_nodes.append(
        ctx.add_node(EvidenceNode(evidence_id=bid, department="E", epistemic_status=epi, kind="bisect_result", title=f"Semantic bisect: {bsym}", summary=ctx.policy.redact_text(str(bd.get("reason") or f"first_bad={bad_c}")), file=bf, symbol=bsym, commit=bad_c, confidence=conf, uncertainty=unc_b, payload={"first_bad_commit": bad_c, "verified_witness": bd.get("verified_witness"), "witness_snapshot_verified": snap_ok, "ambiguous_commits": list(amb)}))
    )


@register_correlation_pass("dept_e_history", order=50)
def run_dept_e_pass(ctx: GraphBuildContext) -> None:
    """Populate Department E historical diff, evolution, and bisect nodes."""
    _add_history_diff_nodes(ctx)
    _add_evolution_and_bisect_nodes(ctx)


@register_correlation_pass("dept_f_refactor", order=60)
def run_dept_f_pass(ctx: GraphBuildContext) -> None:
    """Populate Department F refactor verification nodes."""
    for idx, item in enumerate(ctx.refactor_items or ()):
        rf, fn, cls, v_dict = _norm_file(getattr(item, "file", None)), getattr(item, "function_name", None), str(getattr(item, "classification", "UNKNOWN")), _as_dict(getattr(item, "verdict", None))
        if cls == "EQUIVALENT_REFACTOR":
            epi, conf, unc_r = EpistemicStatus.SOLVER_DERIVED, "high", ()
        elif cls in ("SILENT_BUG_DETECTED", "INTENTIONAL_CHANGE") and v_dict.get("verified_witness") is not None:
            epi, conf, unc_r = EpistemicStatus.INDEPENDENTLY_VERIFIED, "high", ()
        else:
            epi, conf, unc_r = EpistemicStatus.UNKNOWN_UNSUPPORTED, "low", (str(v_dict.get("reason", "Unresolved refactor")),)
        rid = str(getattr(item, "evidence_id", None) or _ev_id("F", {"kind": "refactor_item", "idx": idx, "file": rf, "fn": fn, "cls": cls}))
        ctx.refactor_nodes.append(
            ctx.add_node(
                EvidenceNode(
                    evidence_id=rid, department="F", epistemic_status=epi, kind="refactor_item",
                    title=f"Refactor {cls}: {fn}", summary=ctx.policy.redact_text(f"{rf}:{fn} -> {cls}"),
                    file=rf, symbol=fn, confidence=conf, uncertainty=unc_r,
                    payload={"classification": cls, "verdict_status": v_dict.get("status"), "verified_witness": redact_preserving_schema(v_dict.get("verified_witness"), ctx.policy)},
                )
            )
        )
