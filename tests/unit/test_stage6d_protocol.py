"""Integrity tests for the frozen Stage 6D untouched external OSS benchmark protocol."""

from __future__ import annotations

from pathlib import Path

from benchmarks.stage6b.dataset import _RAW_SPECS as STAGE6B_SPECS
from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase, ToolRunRecord
from benchmarks.stage6c.dataset import _DIFF_SPECS as STAGE6C_DIFF_SPECS
from benchmarks.stage6c.dataset import _OSS_SPECS as STAGE6C_OSS_SPECS
from benchmarks.stage6d.dataset import _RAW_SPECS as STAGE6D_SPECS
from benchmarks.stage6d.runner import _abstention_breakdown

PROTOCOL_MD = Path("docs/validation/STAGE6D_UNTOUCHED_PROTOCOL.md")


def test_stage6d_dataset_is_untouched_and_matches_protocol() -> None:
    assert len(STAGE6D_SPECS) == 14
    ids = [s["case_id"] for s in STAGE6D_SPECS]
    assert ids == [f"D6-{i:02d}" for i in range(1, 15)]

    pos = [s for s in STAGE6D_SPECS if s["ground_truth"] == GroundTruthLabel.CONFIRMED_REGRESSION]
    neg = [s for s in STAGE6D_SPECS if s["ground_truth"] == GroundTruthLabel.EQUIVALENT]
    assert len(pos) == 8
    assert len(neg) == 6

    prior_repos = (
        {s["repo_name"] for s in STAGE6B_SPECS}
        | {s["repo_name"] for s in STAGE6C_OSS_SPECS}
        | {s["repo_name"] for s in STAGE6C_DIFF_SPECS}
    )
    d_repos = {s["repo_name"] for s in STAGE6D_SPECS}
    assert d_repos == {"python-tabulate", "tomli", "sqlparse"}
    assert d_repos.isdisjoint(prior_repos)

    for spec in STAGE6D_SPECS:
        assert spec["repo_url"].startswith("https://github.com/")
        assert spec.get("test_file")
        assert spec.get("reproducer_code")

    proto_text = PROTOCOL_MD.read_text(encoding="utf-8")
    for spec in STAGE6D_SPECS:
        assert spec["case_id"] in proto_text
        assert spec["target_func"] in proto_text


def test_stage6d_abstention_breakdown_separates_equivalent_and_unknown() -> None:
    cases = [
        Stage6BCase(
            case_id="D6-09",
            repo_name="tomli",
            repo_url="https://github.com/hukkin/tomli.git",
            fix_sha="a" * 40,
            parent_sha="b" * 40,
            split=DatasetSplit.HELD_OUT,
            title="equiv",
            ground_truth=GroundTruthLabel.EQUIVALENT,
            ground_truth_evidence="e",
            target_file="a.py",
            target_func="f",
            module_name="a",
        ),
        Stage6BCase(
            case_id="D6-10",
            repo_name="tomli",
            repo_url="https://github.com/hukkin/tomli.git",
            fix_sha="c" * 40,
            parent_sha="d" * 40,
            split=DatasetSplit.HELD_OUT,
            title="unk",
            ground_truth=GroundTruthLabel.EQUIVALENT,
            ground_truth_evidence="e",
            target_file="b.py",
            target_func="g",
            module_name="b",
        ),
    ]
    def _rec(cid: str, status: str) -> ToolRunRecord:
        return ToolRunRecord(
            tool_name="TraceLens",
            tool_version="test",
            case_id=cid,
            split="held_out",
            status=status,
            applicable=status != "unsupported",
            predicted_positive=False,
            witness=None,
            reproducer_valid=None,
            core_evidence_fields=(),
            core_evidence_completeness=0.0,
            extended_fields=(),
            runtime_s=0.1,
            peak_memory_kb=0.0,
        )

    recs = [
        _rec("D6-09", "equivalent"),
        _rec("D6-10", "unknown"),
    ]
    bd = _abstention_breakdown(cases, recs)
    assert bd == {"tn_strict_equivalent": 1, "tn_unknown_abstention": 1}
