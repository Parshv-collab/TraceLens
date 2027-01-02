"""Root-cause grouping and Stage 3 correlated findings builder (Department F)."""

from __future__ import annotations

from typing import Any, Sequence

from tracelens.contracts import (
    CallerRelationshipKind,
    CorrelatedFinding,
    EvidenceKind,
    EvidenceNode,
    PropagationEpistemic,
    PropagationReport,
    RootCauseGroup,
)
from tracelens.correlation.graph_utils import (
    _as_dict,
    _ev_id,
    _norm_file,
    _norm_symbol,
    _symbols_match,
    redact_preserving_schema,
)
from tracelens.security import RedactionPolicy, sha256_json


def _lookup_regression_status(
    root_file: str,
    root_symbol: str,
    classification_summary: dict[str, Any] | None,
    intent_assessments: Sequence[Any] | None,
) -> str:
    """Resolve non-conflated regression/intent status separately from propagation."""
    nf = _norm_file(root_file)
    fallback_ia = ""
    for raw_ia in intent_assessments or ():
        ia = _as_dict(raw_ia)
        if _norm_file(ia.get("file")) == nf and _symbols_match(ia.get("symbol"), root_symbol, allow_method_co_name=True):
            cls_val = str(ia.get("classification") or "").lower()
            if cls_val in ("potential_unintended_regression", "requirement_conflict", "intended_change"):
                return cls_val
            if cls_val and not fallback_ia:
                fallback_ia = cls_val
    cats = (classification_summary or {}).get("categories") or {}
    bucket_order = (
        "confirmed_regression",
        "intentional_change",
        "unresolved_behavioural_difference",
        "equivalent_refactor",
        "unknown_unsupported",
    )
    for bucket in bucket_order:
        for entry in cats.get(bucket) or ():
            if _norm_file(entry.get("file")) == nf and _symbols_match(entry.get("symbol"), root_symbol, allow_method_co_name=True):
                return bucket
    return fallback_ia or "unclassified"


def _compute_group_severity(
    verdict_status: str,
    reg_cls: str,
    impacts: list[dict[str, Any]],
    public_apis: list[dict[str, Any]],
) -> tuple[str, str]:
    div_hits = [c for c in impacts if c.get("relationship") == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value]
    pub_div = [p for p in public_apis if p.get("relationship") == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value]
    if reg_cls in ("confirmed_regression", "potential_unintended_regression", "requirement_conflict"):
        if pub_div:
            return "high", f"Regression signal ({reg_cls}) experimentally propagates to {len(pub_div)} public API(s)."
        return "high", f"Regression signal ({reg_cls}) corroborated on root symbol."
    if pub_div:
        return "high", f"Changed behaviour experimentally propagates to {len(pub_div)} public API(s) ({reg_cls})."
    if div_hits or verdict_status == "DIFFERENT":
        return "medium", f"{len(div_hits)} demonstrated caller divergence(s); classification is '{reg_cls}'."
    return "low", f"No demonstrated caller divergence observed; classification is '{reg_cls}'."


def _collect_related_evidence_ids(
    root_file: str,
    root_symbol: str,
    caller_syms: set[str],
    nodes: Sequence[EvidenceNode],
) -> tuple[str, ...]:
    nf = _norm_file(root_file)
    ids: list[str] = []
    for n in nodes:
        n_file = _norm_file(n.file)
        sym_hit = bool(n.symbol and _symbols_match(n.symbol, root_symbol, allow_method_co_name=True))
        caller_hit = n.kind == "caller_propagation" and (n.payload or {}).get("root_symbol") in (root_symbol, _norm_symbol(root_symbol))
        if (n_file == nf and sym_hit) or caller_hit or (n.symbol in caller_syms and n.kind in ("source_symbol", "caller_propagation")):
            if n.evidence_id not in ids:
                ids.append(n.evidence_id)
    return tuple(ids)


def enrich_group_evidence_ids(
    groups: Sequence[dict[str, Any]],
    nodes: Sequence[EvidenceNode],
) -> tuple[dict[str, Any], ...]:
    """Attach graph node evidence_ids (including Stage 3 propagation nodes) to serialized groups."""
    enriched: list[dict[str, Any]] = []
    for raw_g in groups:
        gd = dict(raw_g)
        rf, rsym = str(gd.get("root_file") or ""), str(gd.get("root_symbol") or "")
        impacts = gd.get("affected_callers") or ()
        caller_syms = {str(c.get("caller_symbol")) for c in impacts if isinstance(c, dict) and c.get("caller_symbol")}
        gd["evidence_ids"] = list(_collect_related_evidence_ids(rf, rsym, caller_syms, nodes))
        enriched.append(gd)
    return tuple(enriched)


def _record_one_impact(
    c: dict[str, Any], consequences: list[str], symptoms: list[dict[str, Any]], uncertainties: list[str],
) -> None:
    rel, csym = str(c.get("relationship", "")), str(c.get("caller_symbol", ""))
    provs = [p for p in (c.get("param_provenance") or ()) if isinstance(p, dict)]
    non_uniq = sorted({str(p.get("source")) for p in provs if not p.get("is_unique")})
    qual_note = f" [{'+'.join(non_uniq)}]" if non_uniq else (" [unique]" if provs else "")
    if rel == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value:
        consequences.append(f"Demonstrated divergence in {csym} (hop {c.get('hop_distance')}){qual_note}: {c.get('expected_outcome')} -> {c.get('observed_outcome')}")
        symptoms.append({"kind": "caller_divergence", "caller": csym, "file": c.get("caller_file"), "input": c.get("tested_caller_input"), "param_provenance": provs})
    elif rel == CallerRelationshipKind.ACTUAL_INVOCATION.value:
        consequences.append(f"Invoked & absorbed in {csym}{qual_note}; {c.get('unaffected_scope')}")
    elif rel == CallerRelationshipKind.POSSIBLE_INVOCATION.value:
        if str(c.get("propagation_status", "")) == PropagationEpistemic.PROVEN.value:
            consequences.append(f"Formally proved unreachable in {csym}: {c.get('unaffected_scope')}")
        else:
            consequences.append(f"Potential call site {csym} ({c.get('inversion_status')})")
    elif rel == CallerRelationshipKind.STATIC_REFERENCE.value:
        consequences.append(f"Static reference in {csym}")
    for u_txt in (c.get("uncertainty"), c.get("unaffected_scope")):
        if u_txt and str(u_txt) not in uncertainties:
            uncertainties.append(str(u_txt))
    diag = c.get("inversion_diagnostics") or {}
    if isinstance(diag, dict) and diag.get("budget_exhausted"):
        b_msg = f"Solver query/path budget exhausted on {csym}"
        if b_msg not in uncertainties:
            uncertainties.append(b_msg)


def _summarize_impacts(
    rep_d: dict[str, Any], root_file: str, root_sym: str, verdict_status: str, mut_gaps: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]], list[str], list[dict[str, Any]], list[str]]:
    impacts = [dict(c) for c in (rep_d.get("caller_impacts") or ()) if isinstance(c, dict)]
    modules = sorted({str(c.get("caller_file")) for c in impacts if c.get("caller_file")})
    pub_apis = [c for c in impacts if c.get("public_api_confidence") in ("high", "medium")]
    consequences: list[str] = []
    symptoms: list[dict[str, Any]] = [{"kind": "root_semantic_verdict", "symbol": root_sym, "file": root_file, "status": verdict_status, "witness": rep_d.get("verified_witness")}]
    uncertainties: list[str] = [f"Call cycle detected: {' -> '.join(cy)}" for cy in (rep_d.get("cycles_detected") or ())]
    if rep_d.get("dynamic_boundaries"):
        uncertainties.append(f"{len(rep_d['dynamic_boundaries'])} dynamic dispatch/reflection boundary site(s) limit static reach.")
    for c in impacts:
        _record_one_impact(c, consequences, symptoms, uncertainties)
    for gap in mut_gaps:
        symptoms.append({"kind": "surviving_mutant", "file": gap.get("file"), "lineno": gap.get("lineno"), "witness": gap.get("verified_witness")})
    for ev_item in rep_d.get("expectation_evidence") or ():
        symptoms.append({"kind": "expectation_violation", **dict(ev_item)})
    if rep_d.get("patch_verification"):
        symptoms.append({"kind": "verified_patch", **dict(rep_d["patch_verification"])})
    return impacts, modules, pub_apis, consequences, symptoms, uncertainties


def _build_single_root_group(
    rep_d: dict[str, Any],
    *,
    test_gaps: Sequence[dict[str, Any]],
    classification_summary: dict[str, Any] | None,
    intent_assessments: Sequence[Any] | None,
    evidence_nodes: Sequence[EvidenceNode],
    pol: RedactionPolicy,
) -> RootCauseGroup:
    rf, rsym = str(rep_d.get("root_file") or ""), str(rep_d.get("root_symbol") or "")
    vstat = str(rep_d.get("root_verdict_status") or "UNKNOWN")
    mut_gaps = [g for g in test_gaps if _norm_file(g.get("file")) == _norm_file(rf)]
    impacts, modules, pub_apis, consequences, symptoms, uncs = _summarize_impacts(rep_d, rf, rsym, vstat, mut_gaps)
    reg_cls = _lookup_regression_status(rf, rsym, classification_summary, intent_assessments)
    sev, sev_reason = _compute_group_severity(vstat, reg_cls, impacts, pub_apis)
    caller_syms = {str(c.get("caller_symbol")) for c in impacts if c.get("caller_symbol")}
    ev_ids = _collect_related_evidence_ids(rf, rsym, caller_syms, evidence_nodes)
    gid = f"RCG-{sha256_json({'file': _norm_file(rf) or rf, 'symbol': rsym})[:8]}"
    rec_txt = (
        f"Inspect {rsym} at {rf}:{rep_d.get('root_lineno', 1)} (witness {rep_d.get('verified_witness')}) "
        f"and {sum(1 for c in impacts if c.get('relationship') == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value)} diverged caller(s)."
    )
    return RootCauseGroup(
        group_id=gid, root_symbol=rsym, root_file=rf, root_lineno=int(rep_d.get("root_lineno") or 1),
        what_changed=pol.redact_text(f"{rsym} semantic status={vstat}, witness={redact_preserving_schema(rep_d.get('verified_witness'), pol)}"),
        severity=sev, severity_reason=pol.redact_text(sev_reason), regression_classification=reg_cls,
        affected_callers=tuple(redact_preserving_schema(impacts, pol)),
        affected_modules=tuple(modules), public_apis_impacted=tuple(redact_preserving_schema(pub_apis, pol)),
        downstream_consequences=tuple(pol.redact_text(c) for c in consequences),
        symptoms=tuple(redact_preserving_schema(symptoms, pol)),
        evidence_ids=ev_ids, uncertainties=tuple(pol.redact_text(u) for u in uncs), recommendation=pol.redact_text(rec_txt),
    )


def _synthesis_root_reports(
    seen_keys: set[tuple[str, str]],
    classification_summary: dict[str, Any] | None,
    verified_patches: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Synthesize pseudo-reports for confirmed/unresolved root changes lacking caller propagation."""
    patch_by_key = {
        (_norm_file(str(p.get("file_path") or "")), str(p.get("func_name") or "")): p
        for p in verified_patches
        if isinstance(p, dict)
    }
    extra: list[dict[str, Any]] = []
    cats = (classification_summary or {}).get("categories") or {}
    for bucket in ("confirmed_regression", "unresolved_behavioural_difference"):
        for entry in cats.get(bucket) or ():
            rf = str(entry.get("file") or "")
            rsym = str(entry.get("symbol") or "")
            nf = _norm_file(rf) or rf
            if not rsym:
                continue
            if any(k_f == _norm_file(rf) and _symbols_match(k_s, rsym, allow_method_co_name=True) for k_f, k_s in seen_keys):
                continue
            seen_keys.add((nf, rsym))
            pv = patch_by_key.get((nf, rsym)) or next(
                (v for (pf, ps), v in patch_by_key.items() if pf == nf and _symbols_match(ps, rsym, allow_method_co_name=True)),
                None,
            )
            extra.append(
                {
                    "root_symbol": rsym,
                    "root_file": rf,
                    "root_lineno": int(entry.get("lineno") or 1),
                    "root_verdict_status": str(entry.get("status") or "DIFFERENT"),
                    "verified_witness": entry.get("verified_witness"),
                    "caller_impacts": (),
                    "expectation_evidence": list(entry.get("expectation_evidence") or ()),
                    "patch_verification": pv,
                }
            )
    return extra


def build_root_cause_groups(
    *,
    propagation_reports: Sequence[Any] | None = None,
    classification_summary: dict[str, Any] | None = None,
    intent_assessments: Sequence[Any] | None = None,
    evidence_nodes: Sequence[EvidenceNode] | None = None,
    policy: RedactionPolicy | None = None,
    verified_patches: Sequence[dict[str, Any]] = (),
) -> tuple[RootCauseGroup, ...]:
    """Group downstream callers & symptoms per distinct `(root_file, root_symbol)` without merging separate root edits."""
    pol = policy or RedactionPolicy()
    test_gaps = ((classification_summary or {}).get("categories") or {}).get("test_gap") or ()
    seen_keys: set[tuple[str, str]] = set()
    groups: list[RootCauseGroup] = []
    patch_by_key = {
        (_norm_file(str(p.get("file_path") or "")), str(p.get("func_name") or "")): p
        for p in verified_patches
        if isinstance(p, dict)
    }
    cats = (classification_summary or {}).get("categories") or {}
    cls_entries = [*(cats.get("confirmed_regression") or ()), *(cats.get("unresolved_behavioural_difference") or ())]
    for raw_rep in propagation_reports or ():
        rep_d = dict(_as_dict(raw_rep) if not isinstance(raw_rep, dict) else raw_rep)
        rf, rsym = str(rep_d.get("root_file") or ""), str(rep_d.get("root_symbol") or "")
        nf = _norm_file(rf) or rf
        vstat = str(rep_d.get("root_verdict_status") or "UNKNOWN")
        if not rsym or (rf, rsym) in seen_keys or (vstat != "DIFFERENT" and not (rep_d.get("caller_impacts") or ())):
            continue
        seen_keys.add((nf, rsym))
        seen_keys.add((rf, rsym))
        matching_cls = next(
            (e for e in cls_entries if (_norm_file(e.get("file")) or e.get("file")) == nf and _symbols_match(e.get("symbol"), rsym, allow_method_co_name=True)),
            None,
        )
        if matching_cls and matching_cls.get("expectation_evidence"):
            rep_d["expectation_evidence"] = list(matching_cls["expectation_evidence"])
        pv = next(
            (v for (pf, ps), v in patch_by_key.items() if pf == nf and _symbols_match(ps, rsym, allow_method_co_name=True)),
            None,
        )
        if pv is not None:
            rep_d["patch_verification"] = pv
        groups.append(
            _build_single_root_group(
                rep_d, test_gaps=test_gaps, classification_summary=classification_summary,
                intent_assessments=intent_assessments, evidence_nodes=evidence_nodes or (), pol=pol,
            )
        )
    for syn_rep in _synthesis_root_reports(seen_keys, classification_summary, verified_patches):
        groups.append(
            _build_single_root_group(
                syn_rep, test_gaps=test_gaps, classification_summary=classification_summary,
                intent_assessments=intent_assessments, evidence_nodes=evidence_nodes or (), pol=pol,
            )
        )
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    groups.sort(key=lambda g: (sev_rank.get(g.severity, 3), g.root_file, g.root_symbol))
    return tuple(groups)


def _append_prop_findings(
    propagation_reports: Sequence[Any] | None,
    node_by_id: dict[str, EvidenceNode],
    adj_fn: Any,
    next_id_fn: Any,
    policy: RedactionPolicy,
) -> list[CorrelatedFinding]:
    out: list[CorrelatedFinding] = []
    for r_idx, raw_rep in enumerate(propagation_reports or ()):
        rep = raw_rep if isinstance(raw_rep, dict) else (raw_rep.to_dict() if isinstance(raw_rep, PropagationReport) else _as_dict(raw_rep))
        rsym = str(rep.get("root_symbol") or "")
        for c_idx, imp in enumerate(rep.get("caller_impacts") or ()):
            pstat = str(imp.get("propagation_status", ""))
            if pstat not in (PropagationEpistemic.EXPERIMENTALLY_OBSERVED.value, PropagationEpistemic.PROVEN.value):
                continue
            pid = _ev_id("F", {"kind": "caller_propagation", "r_idx": r_idx, "c_idx": c_idx, "root": rsym, "caller": imp.get("caller_symbol")})
            node = node_by_id.get(pid)
            if node is None:
                continue
            rel = str(imp.get("relationship", ""))
            ev_kind = EvidenceKind.SOLVER_RESULT if pstat == PropagationEpistemic.PROVEN.value else EvidenceKind.VERIFIED_OBSERVATION
            sum_txt = (
                f"{rsym} -> {imp.get('caller_symbol')}: {imp.get('unaffected_scope')}"
                if pstat == PropagationEpistemic.PROVEN.value
                else f"{rsym} -> {imp.get('caller_symbol')}: {imp.get('expected_outcome')} vs {imp.get('observed_outcome')}"
            )
            out.append(
                CorrelatedFinding(
                    finding_id=next_id_fn("PROP"), evidence_kind=ev_kind,
                    title=f"Caller propagation ({rel}): {imp.get('caller_symbol', '?')}",
                    summary=policy.redact_text(sum_txt),
                    file=imp.get("caller_file"), lineno=imp.get("caller_lineno"), details=redact_preserving_schema(imp, policy),
                    evidence_id=pid, epistemic_status=node.epistemic_status,
                    confidence=node.confidence, uncertainty_reasons=node.uncertainty, related_evidence_ids=adj_fn(pid),
                )
            )
    return out


def build_stage3_findings(
    *,
    propagation_reports: Sequence[Any] | None = None,
    root_cause_groups: Sequence[Any] | None = None,
    node_by_id: dict[str, EvidenceNode],
    adj_fn: Any,
    next_id_fn: Any,
    policy: RedactionPolicy,
) -> list[CorrelatedFinding]:
    """Emit CorrelatedFindings for RootCauseGroups and experimentally observed caller propagations."""
    findings: list[CorrelatedFinding] = []
    for g_idx, raw_g in enumerate(root_cause_groups or ()):
        gd = _as_dict(raw_g) if not isinstance(raw_g, dict) else raw_g
        gid = _ev_id("F", {"kind": "root_cause_group", "idx": g_idx, "group_id": gd.get("group_id"), "root_symbol": gd.get("root_symbol")})
        node = node_by_id.get(gid)
        if node is None:
            continue
        reg_cls = str(gd.get("regression_classification") or "unclassified")
        ev_kind = EvidenceKind.RECOMMENDATION if gd.get("severity") == "high" else EvidenceKind.VERIFIED_OBSERVATION
        findings.append(
            CorrelatedFinding(
                finding_id=next_id_fn("RCG"), evidence_kind=ev_kind,
                title=f"Root-cause group [{gd.get('severity', 'medium')}]: {gd.get('root_symbol', '?')}",
                summary=policy.redact_text(f"{gd.get('what_changed', '')} | {len(gd.get('affected_callers') or ())} caller(s), classification={reg_cls}"),
                file=gd.get("root_file"), lineno=gd.get("root_lineno"), details=redact_preserving_schema(gd, policy),
                evidence_id=gid, epistemic_status=node.epistemic_status,
                confidence=node.confidence, uncertainty_reasons=node.uncertainty, related_evidence_ids=adj_fn(gid),
            )
        )
    findings.extend(_append_prop_findings(propagation_reports, node_by_id, adj_fn, next_id_fn, policy))
    return findings
