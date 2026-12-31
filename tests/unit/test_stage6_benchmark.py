"""Unit & integrity tests for the Stage 6 comparative benchmark suite."""

from __future__ import annotations

from benchmarks.stage6.adapters import run_tracelens_case
from benchmarks.stage6.dataset import build_stage6_dataset
from benchmarks.stage6.independent_validator import validate_stage6_results
from benchmarks.stage6.models import GroundTruthLabel
from benchmarks.stage6.scoring import compute_comparator_metrics, compute_matched_comparison


def test_stage6_dataset_has_unique_ids_and_all_ground_truth_evidence() -> None:
    cases = build_stage6_dataset()
    assert len(cases) >= 15
    ids = [c.case_id for c in cases]
    assert len(ids) == len(set(ids))
    assert all(c.ground_truth_evidence.strip() for c in cases)
    assert any(c.ground_truth == GroundTruthLabel.CONFIRMED_REGRESSION for c in cases)
    assert any(c.ground_truth == GroundTruthLabel.EQUIVALENT for c in cases)
    assert any(c.ground_truth == GroundTruthLabel.NONDETERMINISTIC for c in cases)
    assert any(c.ground_truth == GroundTruthLabel.UNSUPPORTED for c in cases)


def test_stage6_scoring_and_independent_validator_on_representative_subset() -> None:
    cases = build_stage6_dataset()[:4]
    records = [run_tracelens_case(c) for c in cases]
    metrics = compute_comparator_metrics(cases, records)
    assert metrics.tp == 4
    assert metrics.fp == 0
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    payload = {
        "tracelens_metrics": metrics.to_dict(),
        "matched_vs_crosshair": compute_matched_comparison(cases, records, records),
    }
    val = validate_stage6_results(cases, records, records, payload)
    assert val["valid"] is True
    assert val["errors"] == []
