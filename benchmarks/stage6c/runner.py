"""Stage 6C fresh held-out comparative benchmark runner."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.stage6b.adapters import (
    run_appmap_case,
    run_crosshair_case,
    run_pynguin_case,
    run_tracelens_case,
)
from benchmarks.stage6b.models import ToolRunRecord
from benchmarks.stage6b.scoring import compute_matched_comparison, compute_metrics
from benchmarks.stage6c.dataset import (
    STAGE6C_CACHE_ROOT,
    build_stage6c_dataset,
    verify_stage6c_ground_truth,
)

DEFAULT_ARTIFACT_DIR = Path("docs/validation/artifacts_stage6c")
PROTOCOL_PATH = Path(__file__).resolve().parents[2] / "docs" / "validation" / "STAGE6C_FROZEN_PROTOCOL.md"
SCORING_NOTE = (
    "Frozen S-02-era scoring: error/timeout/unsupported/not_evaluated runs are excluded "
    "from the confusion matrix and evidence averages; UNKNOWN/UNSUPPORTED TraceLens "
    "verdicts receive no detection credit; historical detections require a validated "
    "non-equivalent fix with contract_violated=true and executed pre/post observations; "
    "matched comparisons use the exact shared evaluated-case set for both tools."
)


def _git_head() -> str | None:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def run_stage6c(
    *,
    artifact_dir: Path = DEFAULT_ARTIFACT_DIR,
    cache_root: Path = STAGE6C_CACHE_ROOT,
) -> dict[str, Any]:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    raw_root = artifact_dir / "raw_runs"
    if raw_root.exists():
        shutil.rmtree(raw_root)
    cases = build_stage6c_dataset(cache_root=cache_root)
    gt = verify_stage6c_ground_truth(cases, cache_root=cache_root)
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
    matched = {
        "TraceLens_vs_CrossHair": compute_matched_comparison(cases, tl_recs, ch_recs),
        "TraceLens_vs_AppMap": compute_matched_comparison(cases, tl_recs, am_recs),
        "TraceLens_vs_Pynguin": compute_matched_comparison(cases, tl_recs, pg_recs),
    }
    protocol_sha256 = (
        hashlib.sha256(PROTOCOL_PATH.read_bytes()).hexdigest() if PROTOCOL_PATH.is_file() else None
    )
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "git_head": _git_head(),
        "protocol": {
            "document": str(PROTOCOL_PATH.relative_to(Path(__file__).resolve().parents[2])),
            "sha256": protocol_sha256,
            "frozen_at": "2027-01-02",
            "cases": [
                {
                    "case_id": c.case_id,
                    "split": c.split.value,
                    "ground_truth": c.ground_truth.value,
                    "repo_name": c.repo_name,
                    "is_method": c.is_method,
                }
                for c in cases
            ],
        },
        "scoring_note": SCORING_NOTE,
        "total_cases": len(cases),
        "ground_truth_all_verified": gt["all_verified"],
        "metrics_overall": overall,
        "matched_comparisons": matched,
        "records": {name: [r.to_dict() for r in recs] for name, recs in tools.items()},
    }
    (artifact_dir / "stage6c_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    res = run_stage6c()
    print(f"GT verified: {res['ground_truth_all_verified']} ({res['total_cases']} cases)")
    for name, m in res["metrics_overall"].items():
        print(
            f"  {name}: app={m['applicable_cases']}/{m['total_cases']} "
            f"TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']} "
            f"P={m['precision']} R={m['recall']} F1={m['f1']} Yield={m['actionable_yield']} "
            f"CoreEv={m['mean_core_evidence_completeness']}"
        )
