"""Equalized, auditable scoring engine for Stage 6B external benchmarks."""

from __future__ import annotations

from typing import Any

from benchmarks.stage6b.models import ComparatorMetrics, Stage6BCase, ToolRunRecord

# Universal core evidence fields applicable to all behavioural diff/test tools.
CORE_EVIDENCE_FIELDS: tuple[str, ...] = (
    "concrete_input",
    "before_observation",
    "after_observation",
    "execution_path",
    "explanation",
    "reproduction_instructions",
)

# Extended intelligence fields reported separately so comparators are not penalized.
EXTENDED_INTELLIGENCE_FIELDS: tuple[str, ...] = (
    "relevant_callers",
    "applicable_contract",
    "intent_classification",
)


def compute_metrics(
    cases: list[Stage6BCase],
    records: list[ToolRunRecord],
) -> ComparatorMetrics:
    """Compute confusion matrix, F1, actionable yield, and equalized evidence completeness."""
    case_map = {c.case_id: c for c in cases}
    # Error/timeout/unsupported/not-evaluated runs are excluded from the confusion matrix
    # rather than being counted as correct rejections (true negatives).
    excluded_statuses = {"error", "timeout", "unsupported", "not_evaluated"}
    applicable = [
        r for r in records
        if r.applicable and not r.timed_out and r.status not in excluded_statuses
    ]
    tp = fp = fn = tn = 0
    actionable_yield = 0
    false_equiv = 0
    equiv_denom = 0

    for rec in applicable:
        case = case_map[rec.case_id]
        if case.is_positive_regression():
            if rec.predicted_positive:
                tp += 1
                if rec.witness is not None and rec.reproducer_valid is not False:
                    actionable_yield += 1
            else:
                fn += 1
            equiv_denom += 1
            if rec.status == "equivalent":
                false_equiv += 1
        else:
            if rec.predicted_positive:
                fp += 1
            else:
                tn += 1

    evaluated = bool(applicable)
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec_val = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec_val / (prec + rec_val)) if evaluated and (prec + rec_val) > 0 else 0.0

    repro_checked = [r for r in applicable if r.reproducer_valid is not None]
    # n_app counts only records with an evaluable prediction; excluded records are separate.
    repro_rate = (
        sum(1 for r in repro_checked if r.reproducer_valid) / len(repro_checked)
        if repro_checked
        else None
    )
    n_app = len(applicable)
    n_tot = len(records)
    total_rt = sum(r.runtime_s for r in records)
    mean_rt = (total_rt / n_tot) if n_tot else 0.0
    mean_mem = (sum(r.peak_memory_kb for r in records) / n_tot) if n_tot else 0.0
    mean_ev = (sum(r.core_evidence_completeness for r in applicable) / n_app) if n_app else 0.0
    unsup_rate = (sum(1 for r in records if r.status == "unsupported") / n_tot) if n_tot else 0.0
    unk_rate = (sum(1 for r in records if r.status == "unknown") / n_tot) if n_tot else 0.0
    to_rate = (sum(1 for r in records if r.timed_out) / n_tot) if n_tot else 0.0
    fe_rate = (false_equiv / equiv_denom) if equiv_denom else 0.0

    return ComparatorMetrics(
        tool_name=records[0].tool_name if records else "unknown",
        tool_version=records[0].tool_version if records else "unknown",
        total_cases=n_tot,
        applicable_cases=n_app,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=prec,
        recall=rec_val,
        f1=f1,
        actionable_yield=actionable_yield,
        reproducer_validity_rate=repro_rate,
        mean_core_evidence_completeness=mean_ev,
        unsupported_rate=unsup_rate,
        unknown_rate=unk_rate,
        false_equivalence_rate=fe_rate,
        timeout_rate=to_rate,
        total_runtime_s=total_rt,
        mean_runtime_s=mean_rt,
        mean_peak_memory_kb=mean_mem,
    )


def compute_matched_comparison(
    cases: list[Stage6BCase],
    tl_records: list[ToolRunRecord],
    cmp_records: list[ToolRunRecord],
) -> dict[str, Any]:
    """Compare TraceLens vs a competitor on the exact subset where both are applicable."""
    excluded_statuses = {"error", "timeout", "unsupported", "not_evaluated"}

    def _evaluable(rec: ToolRunRecord) -> bool:
        return rec.applicable and not rec.timed_out and rec.status not in excluded_statuses

    tl_map = {r.case_id: r for r in tl_records}
    cmp_map = {r.case_id: r for r in cmp_records}
    shared_ids = [c.case_id for c in cases if _evaluable(tl_map[c.case_id]) and _evaluable(cmp_map[c.case_id])]
    shared_cases = [c for c in cases if c.case_id in shared_ids]
    tl_m = compute_metrics(shared_cases, [tl_map[i] for i in shared_ids])
    cmp_m = compute_metrics(shared_cases, [cmp_map[i] for i in shared_ids])
    return {
        "shared_applicable_cases": len(shared_ids),
        "shared_case_ids": shared_ids,
        "tracelens": tl_m.to_dict(),
        "competitor": cmp_m.to_dict(),
    }
