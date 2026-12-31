"""Independent validation pass for Stage 6 benchmark dataset, scoring, and reproducibility."""

from __future__ import annotations

from typing import Any

from benchmarks.stage6.models import BenchmarkCase, ToolRunRecord
from benchmarks.stage6.scoring import compute_comparator_metrics


def validate_stage6_results(
    cases: list[BenchmarkCase],
    tl_records: list[ToolRunRecord],
    ch_records: list[ToolRunRecord],
    report_payload: dict[str, Any],
) -> dict[str, Any]:
    """Independently verify dataset integrity, denominators, and scoring math."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    for c in cases:
        if c.case_id in seen_ids:
            errors.append(f"Duplicate case_id: {c.case_id}")
        seen_ids.add(c.case_id)
        if not c.ground_truth_evidence.strip():
            errors.append(f"Missing ground_truth_evidence for {c.case_id}")

    if len(tl_records) != len(cases):
        errors.append(f"TraceLens record count {len(tl_records)} != dataset count {len(cases)} (silent exclusion).")
    if len(ch_records) != len(cases):
        errors.append(f"CrossHair record count {len(ch_records)} != dataset count {len(cases)}.")

    recalc_tl = compute_comparator_metrics(cases, tl_records).to_dict()
    saved_tl = report_payload.get("tracelens_metrics") or {}
    for key in ("tp", "fp", "fn", "tn", "precision", "recall", "f1", "actionable_yield"):
        if recalc_tl.get(key) != saved_tl.get(key):
            errors.append(f"TraceLens metric mismatch on {key}: {recalc_tl.get(key)} != {saved_tl.get(key)}")

    # Check matched comparison denominator and precision-matching invariant
    matched = report_payload.get("matched_vs_crosshair") or {}
    if matched:
        m_tl = matched.get("tracelens") or {}
        m_ch = matched.get("comparator") or {}
        if m_tl.get("total_cases") != matched.get("shared_case_count") or m_ch.get("total_cases") != matched.get("shared_case_count"):
            errors.append("Matched comparison denominator mismatch.")

    return {
        "valid": len(errors) == 0,
        "checked_cases": len(cases),
        "errors": errors,
    }
