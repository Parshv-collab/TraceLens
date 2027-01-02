"""Stage 6D Untouched External OSS Comparative Benchmark Runner."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.stage6b.adapters import (
    run_appmap_case,
    run_crosshair_case,
    run_pynguin_case,
    run_tracelens_case,
)
from benchmarks.stage6b.models import Stage6BCase, ToolRunRecord
from benchmarks.stage6b.scoring import compute_matched_comparison, compute_metrics
from benchmarks.stage6d.dataset import (
    STAGE6D_CACHE_ROOT,
    build_stage6d_dataset,
    verify_stage6d_ground_truth,
)

DEFAULT_ARTIFACT_DIR = Path("docs/validation/artifacts_stage6d")
PROTOCOL_PATH = Path("docs/validation/STAGE6D_UNTOUCHED_PROTOCOL.md")


def _abstention_breakdown(cases: list[Stage6BCase], recs: list[ToolRunRecord]) -> dict[str, int]:
    neg_ids = {c.case_id for c in cases if not c.is_positive_regression()}
    eval_neg = [
        r for r in recs
        if r.applicable and not r.timed_out and r.status not in ("error", "timeout", "unsupported", "not_evaluated") and r.case_id in neg_ids
    ]
    return {
        "tn_strict_equivalent": sum(1 for r in eval_neg if r.status == "equivalent"),
        "tn_unknown_abstention": sum(1 for r in eval_neg if r.status == "unknown"),
    }


def run_stage6d(
    *,
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
    cache_root: Path = STAGE6D_CACHE_ROOT,
) -> dict[str, Any]:
    raw_dir = artifact_dir / "raw_runs"
    if raw_dir.exists():
        shutil.rmtree(raw_dir)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    cases = build_stage6d_dataset(cache_root=cache_root)
    gt = verify_stage6d_ground_truth(cases, cache_root=cache_root)
    (artifact_dir / "ground_truth_verification.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")

    tl_recs: list[ToolRunRecord] = []
    ch_recs: list[ToolRunRecord] = []
    am_recs: list[ToolRunRecord] = []
    pg_recs: list[ToolRunRecord] = []
    for c in cases:
        tl_recs.append(run_tracelens_case(c, cache_root=cache_root, artifact_dir=artifact_dir))
        ch_recs.append(run_crosshair_case(c, cache_root=cache_root, artifact_dir=artifact_dir))
        am_recs.append(run_appmap_case(c, cache_root=cache_root, artifact_dir=artifact_dir))
        pg_recs.append(run_pynguin_case(c, cache_root=cache_root, artifact_dir=artifact_dir))

    tools = {"TraceLens": tl_recs, "CrossHair": ch_recs, "AppMap": am_recs, "Pynguin": pg_recs}
    overall = {name: compute_metrics(cases, recs).to_dict() for name, recs in tools.items()}
    abstentions = {name: _abstention_breakdown(cases, recs) for name, recs in tools.items()}
    matched = {
        "TraceLens_vs_CrossHair": compute_matched_comparison(cases, tl_recs, ch_recs),
        "TraceLens_vs_AppMap": compute_matched_comparison(cases, tl_recs, am_recs),
        "TraceLens_vs_Pynguin": compute_matched_comparison(cases, tl_recs, pg_recs),
    }
    proto_sha = hashlib.sha256(PROTOCOL_PATH.read_bytes()).hexdigest() if PROTOCOL_PATH.is_file() else ""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "protocol_sha256": proto_sha,
        "total_cases": len(cases),
        "ground_truth_all_verified": gt["all_verified"],
        "metrics_overall": overall,
        "tn_breakdown": abstentions,
        "matched_comparisons": matched,
        "records": {name: [r.to_dict() for r in recs] for name, recs in tools.items()},
    }
    (artifact_dir / "stage6d_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_stage6d()
    print(f"GT verified: {res['ground_truth_all_verified']} ({res['total_cases']} cases)")
    for name, m in res["metrics_overall"].items():
        ab = res["tn_breakdown"][name]
        print(
            f"  {name}: eval={m['applicable_cases']}/{m['total_cases']} "
            f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} (equiv={ab['tn_strict_equivalent']}, unk={ab['tn_unknown_abstention']}) "
            f"P={m['precision']} R={m['recall']} F1={m['f1']} Yield={m['actionable_yield']} "
            f"CoreEv={m['mean_core_evidence_completeness']} rt={m['total_runtime_s']:.2f}s"
        )
