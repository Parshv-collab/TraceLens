"""Executable Stage 6 comparative benchmark runner and Markdown/JSON/PDF exporter."""

from __future__ import annotations

import argparse
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.stage6.adapters import (
    find_crosshair_bin,
    run_crosshair_case,
    run_tracelens_case,
    run_unavailable_comparator,
)
from benchmarks.stage6.dataset import build_stage6_dataset
from benchmarks.stage6.independent_validator import validate_stage6_results
from benchmarks.stage6.scoring import compute_comparator_metrics, compute_matched_comparison


def run_stage6_benchmark(
    *,
    realworld_lab_path: str | None = None,
    out_json: str = "docs/validation/artifacts_stage6/stage6_results.json",
    out_md: str = "docs/validation/STAGE6_BENCHMARK_REPORT.md",
) -> dict[str, Any]:
    """Run the full Stage 6 benchmark and independent validation pass."""
    cases = build_stage6_dataset(realworld_lab_path=realworld_lab_path)
    tl_records = [run_tracelens_case(c) for c in cases]
    ch_bin = find_crosshair_bin()
    ch_records = [run_crosshair_case(c, crosshair_bin=ch_bin) for c in cases]
    appmap_records = [run_unavailable_comparator("AppMap", c, "AppMap Python runtime agent not installed locally; capability matrix only.") for c in cases]
    pynguin_records = [run_unavailable_comparator("Pynguin", c, "Pynguin search-based generator not installed locally; capability matrix only.") for c in cases]

    tl_metrics = compute_comparator_metrics(cases, tl_records).to_dict()
    ch_metrics = compute_comparator_metrics(cases, ch_records).to_dict()
    matched_ch = compute_matched_comparison(cases, tl_records, ch_records)

    payload: dict[str, Any] = {
        "schema_version": "6.0.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "dataset_count": len(cases),
        "tracelens_metrics": tl_metrics,
        "crosshair_metrics": ch_metrics,
        "matched_vs_crosshair": matched_ch,
        "tracelens_records": [r.to_dict() for r in tl_records],
        "crosshair_records": [r.to_dict() for r in ch_records],
        "unavailable_comparators": {
            "AppMap": appmap_records[0].error_detail if appmap_records else "",
            "Pynguin": pynguin_records[0].error_detail if pynguin_records else "",
        },
    }
    validation = validate_stage6_results(cases, tl_records, ch_records, payload)
    payload["independent_validation"] = validation

    json_p = Path(out_json)
    json_p.parent.mkdir(parents=True, exist_ok=True)
    json_p.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    md_p = Path(out_md)
    md_p.parent.mkdir(parents=True, exist_ok=True)
    md_p.write_text(_render_markdown_report(payload), encoding="utf-8")
    return payload


def _render_markdown_report(payload: dict[str, Any]) -> str:
    tl = payload["tracelens_metrics"]
    ch = payload["crosshair_metrics"]
    mc = payload["matched_vs_crosshair"]
    val = payload["independent_validation"]
    lines = [
        "# TraceLens Stage 6 — Real-World Accuracy & Competitive Benchmark Report",
        "",
        f"- **Generated (UTC):** `{payload['generated_utc']}`",
        f"- **Python / Platform:** `{payload['python_version']}` / `{payload['platform']}`",
        f"- **Dataset Size:** `{payload['dataset_count']}` cases across categories A–M",
        f"- **Independent Validation:** `valid={val['valid']}` (`checked={val['checked_cases']}`, errors={len(val['errors'])})",
        "",
        "## 1. Overall Metrics (All Applicable Cases)",
        "",
        "| Tool | Applicable | TP | FP | FN | TN | Precision | Recall | F1 | Actionable Yield | Evidence Completeness | Mean Runtime (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        f"| **TraceLens** | {tl['applicable_cases']}/{tl['total_cases']} | {tl['tp']} | {tl['fp']} | {tl['fn']} | {tl['tn']} | {tl['precision']:.4f} | {tl['recall']:.4f} | {tl['f1']:.4f} | {tl['actionable_yield']} | {tl['mean_evidence_completeness']:.2%} | {tl['mean_runtime_s']:.3f} |",
        f"| **CrossHair (`diffbehavior`)** | {ch['applicable_cases']}/{ch['total_cases']} | {ch['tp']} | {ch['fp']} | {ch['fn']} | {ch['tn']} | {ch['precision']:.4f} | {ch['recall']:.4f} | {ch['f1']:.4f} | {ch['actionable_yield']} | {ch['mean_evidence_completeness']:.2%} | {ch['mean_runtime_s']:.3f} |",
        "",
        "## 2. Matched-Set Primary Metric (Actionable Bug Discovery Yield at Matched Precision)",
        "",
        f"- **Shared Applicable Cases:** `{mc['shared_case_count']}`",
        f"- **TraceLens Yield / Precision:** `{mc['tracelens']['actionable_yield']}` / `{mc['tracelens']['precision']:.4f}`",
        f"- **CrossHair Yield / Precision:** `{mc['comparator']['actionable_yield']}` / `{mc['comparator']['precision']:.4f}`",
        f"- **Relative Yield Improvement:** `{mc['yield_improvement_pct']}%`",
        f"- **50% Target Met:** `{mc['target_50pct_met']}` — {mc['note']}",
        "",
        "## 3. Per-Case Outcomes",
        "",
        "| Case | TraceLens Status | TraceLens Witness | CrossHair Status |",
        "|---|---|---|---|",
    ]
    ch_by_id = {r["case_id"]: r for r in payload["crosshair_records"]}
    for r in payload["tracelens_records"]:
        cr = ch_by_id.get(r["case_id"], {})
        lines.append(f"| `{r['case_id']}` | `{r['status']}` | `{r['witness']}` | `{cr.get('status')}` |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Stage 6 comparative benchmark.")
    parser.add_argument("--lab", default="../TraceLens-RealWorld-Lab")
    parser.add_argument("--out-json", default="docs/validation/artifacts_stage6/stage6_results.json")
    parser.add_argument("--out-md", default="docs/validation/STAGE6_BENCHMARK_REPORT.md")
    args = parser.parse_args()
    res = run_stage6_benchmark(realworld_lab_path=args.lab, out_json=args.out_json, out_md=args.out_md)
    print(json.dumps({"tracelens": res["tracelens_metrics"], "crosshair": res["crosshair_metrics"], "matched": res["matched_vs_crosshair"], "valid": res["independent_validation"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
