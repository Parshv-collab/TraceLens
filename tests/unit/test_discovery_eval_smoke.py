"""Offline unit smoke tests for discovery_eval disjointness, dataset integrity, and anti-inflation scoring."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from benchmarks.discovery_eval.dataset import _RAW_CASES, EXCLUDED_STAGE6_REPOS, ensure_eval_repo
from benchmarks.discovery_eval.models import (
    ChallengeCategory,
    DiscoveryEvalCase,
    EvalRunRecord,
    EvalSplit,
    GroundTruthKind,
)
from benchmarks.discovery_eval.runner import _score_single_result, summarize_records


def test_discovery_eval_dataset_disjoint_and_complete() -> None:
    assert len(_RAW_CASES) == 27
    seen_ids: set[str] = set()
    by_split: dict[EvalSplit, int] = {s: 0 for s in EvalSplit}
    seen_cats: set[ChallengeCategory] = set()
    for spec in _RAW_CASES:
        cid = spec["case_id"]
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert spec["repo_name"] not in EXCLUDED_STAGE6_REPOS
        by_split[spec["split"]] += 1
        seen_cats.add(spec["category"])
    assert by_split == {EvalSplit.DEV: 8, EvalSplit.VAL: 8, EvalSplit.HELD_OUT: 11}
    assert seen_cats == set(ChallengeCategory)

    with pytest.raises(ValueError, match="overlaps Stage 6"):
        ensure_eval_repo("click", "https://example.invalid/click.git")


def test_anti_inflation_scoring_separates_unknown_abstain_and_violations() -> None:
    case_abstain = DiscoveryEvalCase(
        case_id="T-ABS",
        split=EvalSplit.DEV,
        category=ChallengeCategory.DC8_HONEST_ABSTENTION,
        repo_name="dummy",
        repo_url="",
        base_sha="a",
        head_sha="b",
        ground_truth=GroundTruthKind.ABSTAIN,
        title="abstain",
        target_file="a.py",
        target_symbol="fn",
        gt_evidence="abstain",
        gt_reproducer="pass",
    )
    fake_bad_res = SimpleNamespace(
        classification_summary={
            "categories": {
                "confirmed_regression": [],
                "unresolved_behavioural_difference": [],
                "intentional_change": [],
                "equivalent_refactor": [{"file": "a.py", "symbol": "fn"}],
                "unknown_unsupported": [],
            }
        },
        semantic_verdicts=[],
        reproducers=[],
        propagation_reports=[{"caller_impacts": [{"propagation_status": "proven"}]}],
        root_cause_groups=[],
        limitations=["missing dep"],
    )
    rec_bad = _score_single_result(case_abstain, "open_ended", fake_bad_res, 0.1)
    assert rec_bad.epistemic_violation is True
    assert len(rec_bad.violation_reasons) == 2

    records = [
        EvalRunRecord(
            case_id="P1", split="dev", category="DC-1", repo_name="r1",
            ground_truth=GroundTruthKind.CONFIRMED_REGRESSION.value, mode="open_ended",
            strict_confirmed=1, actionable_diffs=1, unresolved_diffs=0, equivalents=0,
            unknowns=0, unsupporteds=0, matched_root=True, reproducer_count=1,
            reproducer_valid_count=1, epistemic_violation=False, outcome_bucket="tp_strict_confirmed", runtime_s=1.0,
        ),
        EvalRunRecord(
            case_id="N1", split="dev", category="DC-7", repo_name="r2",
            ground_truth=GroundTruthKind.NON_REGRESSION.value, mode="open_ended",
            strict_confirmed=0, actionable_diffs=0, unresolved_diffs=0, equivalents=0,
            unknowns=2, unsupporteds=0, matched_root=False, reproducer_count=0,
            reproducer_valid_count=0, epistemic_violation=False, outcome_bucket="unknown_abstention_on_negative", runtime_s=0.5,
        ),
        EvalRunRecord(
            case_id="A1", split="dev", category="DC-8", repo_name="r3",
            ground_truth=GroundTruthKind.ABSTAIN.value, mode="open_ended",
            strict_confirmed=0, actionable_diffs=0, unresolved_diffs=0, equivalents=0,
            unknowns=1, unsupporteds=1, matched_root=False, reproducer_count=0,
            reproducer_valid_count=0, epistemic_violation=False, outcome_bucket="tn_abstain_correct", runtime_s=0.2,
        ),
    ]
    summary = summarize_records(records)
    assert summary["tp_strict_confirmed"] == 1
    assert summary["negative_abstained_unknown"] == 1
    assert summary["tn_negative_equivalent"] == 0
    assert summary["abstention_dc8_correct"] == 1
    assert summary["reproducer_validity_rate"] == 1.0
    assert summary["epistemic_violations"] == 0
