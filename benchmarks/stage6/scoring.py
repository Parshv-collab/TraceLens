"""Auditable scoring engine for Stage 6 comparative benchmarks."""

from __future__ import annotations

from typing import Any

from benchmarks.stage6.models import BenchmarkCase, ComparatorMetrics, GroundTruthLabel, ToolRunRecord

EVIDENCE_FIELDS: tuple[str, ...] = (
    "concrete_input",
    "before_observation",
    "after_observation",
    "execution_path",
    "relevant_callers",
    "applicable_contract",
    "explanation",
    "intent_classification",
    "reproduction_instructions",
)


def compute_comparator_metrics(
    cases: list[BenchmarkCase],
    records: list[ToolRunRecord],
) -> ComparatorMetrics:
    """Compute exact TP/FP/FN/TN, Precision, Recall, F1, Yield, and rates without hiding failures."""
    case_map = {c.case_id: c for c in cases}
    applicable = [r for r in records if r.applicable]
    tp = fp = fn = tn = 0
    actionable_yield = 0
    false_equiv = 0
    equiv_denom = 0

    for rec in applicable:
        case = case_map[rec.case_id]
        pos_gt = case.is_positive_regression()
        if pos_gt:
            if rec.predicted_positive:
                tp += 1
                if rec.witness is not None and (rec.reproducer_valid is not False):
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
            if case.ground_truth in (GroundTruthLabel.NONDETERMINISTIC, GroundTruthLabel.UNKNOWN, GroundTruthLabel.UNSUPPORTED):
                equiv_denom += 1
                if rec.status == "equivalent":
                    false_equiv += 1

    prec = tp / (tp + fp) if (tp + fp) > 0 else (1.0 if tp == 0 and fp == 0 else 0.0)
    rec_val = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec_val / (prec + rec_val)) if (prec + rec_val) > 0 else 0.0

    repro_checked = [r for r in applicable if r.reproducer_valid is not None]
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
    mean_ev = (sum(r.evidence_completeness for r in applicable) / n_app) if n_app else 0.0
    unsup_rate = (sum(1 for r in records if r.status == "unsupported") / n_tot) if n_tot else 0.0
    unk_rate = (sum(1 for r in records if r.status == "unknown") / n_tot) if n_tot else 0.0
    to_rate = (sum(1 for r in records if r.timed_out) / n_tot) if n_tot else 0.0
    fe_rate = (false_equiv / equiv_denom) if equiv_denom else 0.0
    throughput = (n_app / total_rt) if total_rt > 0 else 0.0

    tool_name = records[0].tool_name if records else "unknown"
    tool_ver = records[0].tool_version if records else "unknown"
    return ComparatorMetrics(
        tool_name=tool_name,
        tool_version=tool_ver,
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
        mean_evidence_completeness=mean_ev,
        unsupported_rate=unsup_rate,
        unknown_rate=unk_rate,
        false_equivalence_rate=fe_rate,
        timeout_rate=to_rate,
        total_runtime_s=total_rt,
        mean_runtime_s=mean_rt,
        mean_peak_memory_kb=mean_mem,
        throughput_cases_per_sec=throughput,
    )


def compute_matched_comparison(
    cases: list[BenchmarkCase],
    tl_records: list[ToolRunRecord],
    cmp_records: list[ToolRunRecord],
    *,
    min_precision: float = 0.90,
) -> dict[str, Any]:
    """Compare TraceLens vs one comparator on their exact shared applicable case set."""
    tl_by_id = {r.case_id: r for r in tl_records if r.applicable}
    cmp_by_id = {r.case_id: r for r in cmp_records if r.applicable}
    shared_ids = sorted(set(tl_by_id) & set(cmp_by_id))
    shared_cases = [c for c in cases if c.case_id in shared_ids]
    tl_shared = [tl_by_id[cid] for cid in shared_ids]
    cmp_shared = [cmp_by_id[cid] for cid in shared_ids]

    tl_m = compute_comparator_metrics(shared_cases, tl_shared)
    cmp_m = compute_comparator_metrics(shared_cases, cmp_shared)

    if cmp_m.actionable_yield == 0:
        improvement_pct = None
        target_met = False
        note = "Comparator actionable yield is 0; relative percentage ratio is undefined."
    else:
        improvement_pct = ((tl_m.actionable_yield / cmp_m.actionable_yield) - 1.0) * 100.0
        target_met = (improvement_pct >= 50.0) and (tl_m.precision >= min_precision) and (tl_m.precision >= cmp_m.precision - 0.05)
        note = (
            f"Target met ({improvement_pct:.1f}% >= 50.0% at precision {tl_m.precision:.2f})."
            if target_met
            else f"Target not met ({improvement_pct:.1f}%, precision={tl_m.precision:.2f})."
        )

    return {
        "shared_case_count": len(shared_ids),
        "tracelens": tl_m.to_dict(),
        "comparator": cmp_m.to_dict(),
        "yield_improvement_pct": round(improvement_pct, 2) if improvement_pct is not None else None,
        "target_50pct_met": target_met,
        "note": note,
    }
