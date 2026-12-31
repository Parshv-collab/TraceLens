"""Stage 6B external benchmark runner and artifact exporter."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.stage6b.adapters import (
    run_appmap_case,
    run_crosshair_case,
    run_pynguin_case,
    run_tracelens_case,
)
from benchmarks.stage6b.dataset import (
    OSS_CACHE_ROOT,
    build_stage6b_dataset,
    verify_ground_truth_independently,
)
from benchmarks.stage6b.models import DatasetSplit, ToolRunRecord
from benchmarks.stage6b.scoring import compute_matched_comparison, compute_metrics

DEFAULT_ARTIFACT_DIR = Path("docs/validation/artifacts_stage6b")


def run_stage6b(
    *,
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
    splits: tuple[DatasetSplit, ...] | None = None,
    cache_root: Path = OSS_CACHE_ROOT,
) -> dict[str, Any]:
    """Execute independent GT verification and all 4 comparators across Stage 6B cases."""
    artifact_dir.mkdir(parents=True, exist_ok=True)
    all_cases = build_stage6b_dataset(cache_root=cache_root)
    cases = [c for c in all_cases if splits is None or c.split in splits]

    gt_report = verify_ground_truth_independently(cases, cache_root=cache_root)
    (artifact_dir / "ground_truth_verification.json").write_text(
        json.dumps(gt_report, indent=2), encoding="utf-8"
    )

    tl_recs: list[ToolRunRecord] = []
    ch_recs: list[ToolRunRecord] = []
    am_recs: list[ToolRunRecord] = []
    pg_recs: list[ToolRunRecord] = []

    for c in cases:
        tl_recs.append(run_tracelens_case(c, cache_root=cache_root, artifact_dir=artifact_dir))
        ch_recs.append(run_crosshair_case(c, cache_root=cache_root, artifact_dir=artifact_dir))
        am_recs.append(run_appmap_case(c, cache_root=cache_root, artifact_dir=artifact_dir))
        pg_recs.append(run_pynguin_case(c, cache_root=cache_root, artifact_dir=artifact_dir))

    tools = {
        "TraceLens": tl_recs,
        "CrossHair": ch_recs,
        "AppMap": am_recs,
        "Pynguin": pg_recs,
    }
    overall_metrics = {
        name: compute_metrics(cases, recs).to_dict() for name, recs in tools.items()
    }
    split_metrics: dict[str, Any] = {}
    for sp in sorted({c.split.value for c in cases}):
        sp_cases = [c for c in cases if c.split.value == sp]
        sp_ids = {c.case_id for c in sp_cases}
        split_metrics[sp] = {
            name: compute_metrics(sp_cases, [r for r in recs if r.case_id in sp_ids]).to_dict()
            for name, recs in tools.items()
        }

    matched = {
        "TraceLens_vs_CrossHair": compute_matched_comparison(cases, tl_recs, ch_recs),
        "TraceLens_vs_AppMap": compute_matched_comparison(cases, tl_recs, am_recs),
        "TraceLens_vs_Pynguin": compute_matched_comparison(cases, tl_recs, pg_recs),
    }

    payload: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_cases": len(cases),
        "splits": [c.split.value for c in cases],
        "ground_truth_all_verified": gt_report["all_verified"],
        "excluded_tools": {
            "RegressQ": "No public PyPI package, CLI, or local API available; excluded."
        },
        "metrics_overall": overall_metrics,
        "metrics_by_split": split_metrics,
        "matched_comparisons": matched,
        "cases": [
            {
                "case_id": c.case_id,
                "repo_name": c.repo_name,
                "repo_url": c.repo_url,
                "parent_sha": c.parent_sha,
                "fix_sha": c.fix_sha,
                "split": c.split.value,
                "title": c.title,
                "ground_truth": c.ground_truth.value,
                "ground_truth_evidence": c.ground_truth_evidence,
                "target_file": c.target_file,
                "target_func": c.target_func,
                "is_method": c.is_method,
            }
            for c in cases
        ],
        "records": {name: [r.to_dict() for r in recs] for name, recs in tools.items()},
    }
    (artifact_dir / "stage6b_results.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8"
    )
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Stage 6B external ground-truth benchmark.")
    parser.add_argument("--split", choices=["development", "validation", "held_out", "all"], default="all")
    parser.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR)
    args = parser.parse_args()
    splits = None if args.split == "all" else (DatasetSplit(args.split),)
    res = run_stage6b(artifact_dir=args.artifact_dir, splits=splits)
    print(f"GT verified: {res['ground_truth_all_verified']} ({res['total_cases']} cases)")
    for name, m in res["metrics_overall"].items():
        print(
            f"  {name}: app={m['applicable_cases']}/{m['total_cases']} "
            f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} "
            f"P={m['precision']} R={m['recall']} F1={m['f1']} Yield={m['actionable_yield']} "
            f"CoreEv={m['mean_core_evidence_completeness']}"
        )


if __name__ == "__main__":
    main()
