"""Unit and integrity tests for Stage 6B external ground-truth benchmark and improvements."""

from __future__ import annotations

import json
from pathlib import Path

from benchmarks.stage6b.dataset import _RAW_SPECS
from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase, ToolRunRecord
from benchmarks.stage6b.scoring import CORE_EVIDENCE_FIELDS, EXTENDED_INTELLIGENCE_FIELDS, compute_metrics

from tracelens.semantic.effect_rules import EffectKind, classify_target_call


def test_stage6b_manifest_splits_and_isolation() -> None:
    assert len(_RAW_SPECS) == 24
    by_split = {sp: [s for s in _RAW_SPECS if s["split"] == sp] for sp in DatasetSplit}
    for sp, items in by_split.items():
        assert len(items) == 8, f"{sp} expected 8 items"
        pos = sum(1 for s in items if s["ground_truth"] == GroundTruthLabel.CONFIRMED_REGRESSION)
        neg = sum(1 for s in items if s["ground_truth"] == GroundTruthLabel.EQUIVALENT)
        assert (pos, neg) == (5, 3)

    sample = Stage6BCase(
        case_id="OSS-TEST",
        repo_name="bottle",
        repo_url="https://github.com/bottlepy/bottle.git",
        fix_sha="a" * 40,
        parent_sha="b" * 40,
        split=DatasetSplit.HELD_OUT,
        title="secret title",
        ground_truth=GroundTruthLabel.CONFIRMED_REGRESSION,
        ground_truth_evidence="secret gt evidence",
        target_file="bottle.py",
        target_func="static_file",
        module_name="bottle",
        reproducer_code="assert False",
    )
    av = sample.adapter_view()
    assert "ground_truth" not in av
    assert "ground_truth_evidence" not in av
    assert "reproducer_code" not in av


def test_stage6b_equalized_core_evidence_scoring() -> None:
    assert len(CORE_EVIDENCE_FIELDS) == 6
    assert len(EXTENDED_INTELLIGENCE_FIELDS) == 3
    case = Stage6BCase(
        case_id="OSS-01",
        repo_name="bottle",
        repo_url="https://github.com/bottlepy/bottle.git",
        fix_sha="a" * 40,
        parent_sha="b" * 40,
        split=DatasetSplit.DEVELOPMENT,
        title="t",
        ground_truth=GroundTruthLabel.CONFIRMED_REGRESSION,
        ground_truth_evidence="gt",
        target_file="bottle.py",
        target_func="static_file",
        module_name="bottle",
    )
    rec = ToolRunRecord(
        tool_name="CrossHair",
        tool_version="0.0.104",
        case_id="OSS-01",
        split="development",
        status="regression",
        applicable=True,
        predicted_positive=True,
        witness={"x": 1},
        reproducer_valid=True,
        core_evidence_fields=CORE_EVIDENCE_FIELDS,
        core_evidence_completeness=1.0,
        extended_fields=(),
        runtime_s=1.0,
        peak_memory_kb=100.0,
    )
    m = compute_metrics([case], [rec])
    assert m.tp == 1
    assert m.mean_core_evidence_completeness == 1.0


def test_effect_rules_getattr_and_http_status_refinements() -> None:
    assert classify_target_call("getattr") == (EffectKind.DYNAMIC_CODE, "call:getattr")
    assert classify_target_call("builtins.getattr") == (EffectKind.DYNAMIC_CODE, "call:getattr")
    assert classify_target_call("eval") == (EffectKind.DYNAMIC_CODE, "call:eval")
    assert classify_target_call("http.client.responses.copy") is None
    assert classify_target_call("http.HTTPStatus.OK") is None
    assert classify_target_call("http.client.HTTPConnection") == (EffectKind.EXTERNAL_IO, "call:http.client.HTTPConnection")


def test_stage6b_artifacts_exist_and_valid() -> None:
    gt_path = Path("docs/validation/artifacts_stage6b/ground_truth_verification.json")
    res_path = Path("docs/validation/artifacts_stage6b/stage6b_results.json")
    assert gt_path.is_file()
    assert res_path.is_file()
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    res = json.loads(res_path.read_text(encoding="utf-8"))
    assert gt["all_verified"] is True
    assert gt["total"] == 24
    assert res["total_cases"] == 24
    assert res["ground_truth_all_verified"] is True
