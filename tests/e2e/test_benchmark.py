"""Black-box acceptance tests for Stage 5 public reproducible benchmark suite."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

import pytest

pytestmark = pytest.mark.release

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BENCH_SCRIPT = REPO_ROOT / "benchmarks" / "run_benchmark.py"
LAB_DIR = pathlib.Path("/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab")

SHARED_METRIC_KEYS = (
    "witness_replay_rate",
    "synthesized_test_validity_rate",
    "unsupported_inconclusive_rates",
    "bisect_accuracy",
    "runtime_s",
    "peak_memory_kb",
    "security_checks",
    "reproducibility_checks",
)


def _git_status_clean(repo: pathlib.Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "status", "--short"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _extract_cohorts(payload: dict) -> dict[str, dict]:
    if "cohorts" in payload and isinstance(payload["cohorts"], dict):
        return payload["cohorts"]
    return payload


def test_benchmark_help_and_cli_flags():
    assert BENCH_SCRIPT.is_file()
    proc = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--help"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    assert "--out-json" in proc.stdout
    assert "--out-md" in proc.stdout
    assert "--oss-mode" in proc.stdout


def test_benchmark_local_mode_three_cohorts_schema_and_lab_integrity(tmp_path):
    assert BENCH_SCRIPT.is_file()
    lab_before = _git_status_clean(LAB_DIR) if LAB_DIR.is_dir() else None

    out_json = tmp_path / "benchmark_v3.json"
    out_md = tmp_path / "BENCHMARK_V3.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(BENCH_SCRIPT),
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--oss-mode",
            "local",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    assert out_json.is_file()
    assert out_md.is_file()

    # Protected TraceLens-RealWorld-Lab must remain completely clean
    if LAB_DIR.is_dir():
        lab_after = _git_status_clean(LAB_DIR)
        assert lab_after == lab_before == ""

    data = json.loads(out_json.read_text(encoding="utf-8"))
    cohorts = _extract_cohorts(data)

    for key in (
        "cohort_1_controlled_ground_truth",
        "cohort_2_independent_oss",
        "cohort_3_unverified_intent",
    ):
        assert key in cohorts, f"Missing cohort {key}"
        sec = cohorts[key]
        for metric_key in SHARED_METRIC_KEYS:
            assert metric_key in sec, f"Missing {metric_key} in {key}"
        assert isinstance(sec["runtime_s"], (int, float)) and sec["runtime_s"] >= 0.0
        assert isinstance(sec["peak_memory_kb"], (int, float)) and sec["peak_memory_kb"] >= 0.0

    # Cohort 1: controlled ground truth with TP/FP/FN/precision/recall
    c1 = cohorts["cohort_1_controlled_ground_truth"]
    cm = c1.get("classification_metrics")
    assert isinstance(cm, dict)
    for k in ("tp", "fp", "fn", "precision", "recall"):
        assert k in cm
    assert cm["tp"] > 0
    assert 0.0 <= cm["precision"] <= 1.0
    assert 0.0 <= cm["recall"] <= 1.0

    # Cohort 2 & Cohort 3: NO manufactured ground truth!
    c2 = cohorts["cohort_2_independent_oss"]
    c3 = cohorts["cohort_3_unverified_intent"]
    assert c2.get("classification_metrics") is None
    assert c3.get("classification_metrics") is None

    # Verify security & reproducibility checks present and passing across cohorts
    for cname, csec in (("cohort_1", c1), ("cohort_2", c2), ("cohort_3", c3)):
        sec_chk = csec["security_checks"]
        rep_chk = csec["reproducibility_checks"]
        assert isinstance(sec_chk, dict), f"{cname} security_checks must be dict"
        assert isinstance(rep_chk, dict), f"{cname} reproducibility_checks must be dict"
        if "leaks_detected" in sec_chk:
            assert sec_chk["leaks_detected"] == 0
        if "passed" in sec_chk:
            assert sec_chk["passed"] is True
        if "deterministic" in rep_chk:
            assert rep_chk["deterministic"] is True
        if "passed" in rep_chk:
            assert rep_chk["passed"] is True

    # Verify Cohort 3 reports honest unverified intent outcomes rather than fabricated accuracy
    assert c3["security_checks"]["uncorroborated_confirmed_regressions"] == 0
    assert sum(c3["unverified_intent_outcomes"].values()) > 0
    assert c3["unsupported_inconclusive_rates"]["total_items"] > 0

    # Verify Markdown report includes reproduction steps and honest reporting
    md_text = out_md.read_text(encoding="utf-8")
    assert "run_benchmark.py" in md_text
    assert "--oss-mode" in md_text
    assert "Cohort 1" in md_text
    assert "Cohort 2" in md_text
    assert "Cohort 3" in md_text
    assert any(w in md_text.lower() for w in ("unsupported", "inconclusive", "unverified"))


def test_benchmark_missing_lab_fallback_still_evaluates_synthetic_ground_truth(tmp_path):
    help_out = subprocess.run(
        [sys.executable, str(BENCH_SCRIPT), "--help"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    if "--lab-path" not in help_out:
        pytest.skip("--lab-path option not exposed by run_benchmark.py")

    out_json = tmp_path / "bench_nolab.json"
    out_md = tmp_path / "bench_nolab.md"
    proc = subprocess.run(
        [
            sys.executable,
            str(BENCH_SCRIPT),
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
            "--oss-mode",
            "local",
            "--lab-path",
            str(tmp_path / "nonexistent_lab"),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + "\n" + proc.stderr
    data = json.loads(out_json.read_text(encoding="utf-8"))
    cohorts = _extract_cohorts(data)
    c1 = cohorts["cohort_1_controlled_ground_truth"]
    assert isinstance(c1["classification_metrics"], dict)
    assert c1["classification_metrics"]["tp"] > 0
    assert cohorts["cohort_2_independent_oss"]["classification_metrics"] is None
    assert cohorts["cohort_3_unverified_intent"]["classification_metrics"] is None
