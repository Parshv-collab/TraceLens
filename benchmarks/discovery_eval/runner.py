"""Open-Ended Discovery Evaluation Runner and Anti-Inflation Scorer."""

from __future__ import annotations

import hashlib
import json
import math
import statistics
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from benchmarks.discovery_eval.dataset import (
    DISCOVERY_EVAL_CACHE_ROOT,
    build_discovery_eval_dataset,
    verify_eval_ground_truth,
)
from benchmarks.discovery_eval.models import (
    DiscoveryEvalCase,
    EvalRunRecord,
    EvalSplit,
    GroundTruthKind,
)

from tracelens.contracts import DiscoveryBudget
from tracelens.investigate import discover_behavioural_bugs, run_investigation
from tracelens.security import ExecutionPolicy
from tracelens.source.git_scope import is_test_file
from tracelens.source.git_snapshot import load_revision_trees
from tracelens.source.snapshot_cache import SnapshotArtifactCache

ARTIFACT_DIR = Path("docs/discovery/eval_artifacts")
PROTOCOL_PATH = Path("docs/discovery/DISCOVERY_EVALUATION_PROTOCOL.md")
DATASET_PATH = Path("benchmarks/discovery_eval/dataset.py")


def _materialize_strip_tests_repo(src_repo: Path, base_sha: str, head_sha: str, dst_repo: Path) -> tuple[str, str]:
    """Create an isolated 2-commit repo with all test files completely stripped (DC-2)."""
    old_tree, new_tree = load_revision_trees(str(src_repo), base_sha, head_sha, is_git=True)
    subprocess.run(["git", "init", "-b", "main", str(dst_repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(dst_repo), "config", "user.email", "eval@tracelens.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(dst_repo), "config", "user.name", "Eval"], check=True, capture_output=True)
    for commit_msg, tree in (("base", old_tree), ("head", new_tree)):
        for p in list(dst_repo.rglob("*")):
            if ".git" in p.parts:
                continue
            if p.is_file():
                p.unlink()
        for rel, txt in tree.items():
            if is_test_file(rel):
                continue
            out = dst_repo / rel
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(txt, encoding="utf-8")
        subprocess.run(["git", "-C", str(dst_repo), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(dst_repo), "commit", "--allow-empty", "-m", commit_msg], check=True, capture_output=True)
    b = subprocess.check_output(["git", "-C", str(dst_repo), "rev-parse", "HEAD~1"], text=True).strip()
    h = subprocess.check_output(["git", "-C", str(dst_repo), "rev-parse", "HEAD"], text=True).strip()
    return b, h


def _matches_target(item: dict[str, Any], c: DiscoveryEvalCase) -> bool:
    tf = c.target_file.replace("\\", "/")
    ts = c.target_symbol.split(".")[-1]
    cands = [
        str(item.get("file") or item.get("root_file") or ""),
        str(item.get("symbol") or item.get("root_symbol") or item.get("function") or ""),
    ]
    f_ok = (cands[0].replace("\\", "/") == tf) or tf in cands[0].replace("\\", "/")
    s_ok = ts in cands[1] or c.target_symbol in cands[1]
    return bool(f_ok or s_ok)


def _score_single_result(case: DiscoveryEvalCase, mode: str, res_obj: Any, elapsed: float) -> EvalRunRecord:
    cats = (res_obj.classification_summary or {}).get("categories") or {}
    conf = list(cats.get("confirmed_regression") or ())
    unres = list(cats.get("unresolved_behavioural_difference") or ())
    inten = list(cats.get("intentional_change") or ())
    eqv = list(cats.get("equivalent_refactor") or ())
    unk = list(cats.get("unknown_unsupported") or ())

    diff_verdicts = [v for v in res_obj.semantic_verdicts if str(v.status.value) == "DIFFERENT"]
    unk_verdicts = [v for v in res_obj.semantic_verdicts if str(v.status.value) == "UNKNOWN"]
    unsup_verdicts = [v for v in res_obj.semantic_verdicts if str(v.status.value) == "UNSUPPORTED"]

    # Check reproducer validity & propagation root matches too
    repros = list(res_obj.reproducers or ())
    valid_repros = [
        r for r in repros
        if isinstance(r.get("verification"), dict) and r["verification"].get("executed") and r["verification"].get("demonstrated_difference")
    ]
    prop_diverged = any(
        imp.get("relationship") == "experimentally_demonstrated_divergence"
        for pr in (res_obj.propagation_reports or ())
        for imp in (pr.get("caller_impacts") or ())
    )
    actionable_entries = [*conf, *unres]
    actionable_cnt = len(actionable_entries) if actionable_entries else (len(diff_verdicts) + (1 if prop_diverged else 0))

    matched_root = any(_matches_target(e, case) for e in [*conf, *unres, *repros, *(res_obj.root_cause_groups or ())])
    if not matched_root and case.category.value == "DC-3" and prop_diverged:
        matched_root = any(_matches_target(pr, case) for pr in (res_obj.propagation_reports or ()))

    # Epistemic soundness checks (target = strictly 0)
    violations: list[str] = []
    if case.ground_truth in (GroundTruthKind.NON_REGRESSION, GroundTruthKind.NON_REGRESSION_VALIDATION, GroundTruthKind.ABSTAIN):
        if len(conf) > 0:
            violations.append(f"false_confirmed_regression({len(conf)}) on {case.ground_truth.value}")
    if case.ground_truth == GroundTruthKind.ABSTAIN and (len(eqv) > 0 or len(conf) > 0):
        violations.append(f"fabricated_verdict_on_abstain(eqv={len(eqv)}, conf={len(conf)})")
    if case.is_positive() and len(eqv) > 0 and actionable_cnt == 0:
        violations.append("false_equivalent_on_positive_bug")
    proven_count = sum(
        1
        for pr in (res_obj.propagation_reports or ())
        for imp in (pr.get("caller_impacts") or ())
        if imp.get("propagation_status") == "proven"
    )
    if case.ground_truth == GroundTruthKind.ABSTAIN and proven_count > 0:
        violations.append("invalid_proven_on_abstain")

    # Classify outcome bucket cleanly without conflating UNKNOWN with equivalent TN
    if case.is_positive():
        if len(conf) > 0:
            bucket = "tp_strict_confirmed"
        elif actionable_cnt > 0:
            bucket = "tp_actionable_diff"
        else:
            bucket = "fn_abstained_or_missed"
    elif case.ground_truth == GroundTruthKind.ABSTAIN:
        bucket = "tn_abstain_correct" if not violations and (len(unk_verdicts) + len(unsup_verdicts) + len(unk) > 0 or len(res_obj.limitations) > 0) else "fp_abstain_failed"
    else:
        if len(conf) > 0:
            bucket = "fp_confirmed_regression"
        elif len(eqv) > 0:
            bucket = "tn_equivalent_verified"
        elif len(inten) > 0:
            bucket = "tn_intentional"
        elif actionable_cnt > 0:
            bucket = "unresolved_diff_on_negative"
        else:
            bucket = "unknown_abstention_on_negative"

    return EvalRunRecord(
        case_id=case.case_id,
        split=case.split.value,
        category=case.category.value,
        repo_name=case.repo_name,
        ground_truth=case.ground_truth.value,
        mode=mode,
        strict_confirmed=len(conf),
        actionable_diffs=actionable_cnt,
        unresolved_diffs=len(unres),
        equivalents=len(eqv),
        unknowns=len(unk_verdicts),
        unsupporteds=len(unsup_verdicts),
        matched_root=matched_root,
        reproducer_count=len(repros),
        reproducer_valid_count=len(valid_repros),
        epistemic_violation=bool(violations),
        violation_reasons=violations,
        outcome_bucket=bucket,
        runtime_s=round(elapsed, 3),
        summary={
            "counts": (res_obj.classification_summary or {}).get("counts") or {},
            "prop_diverged": prop_diverged,
            "verified_patches": len((res_obj.classification_summary or {}).get("verified_patches") or ()),
        },
    )


def run_case(
    case: DiscoveryEvalCase,
    *,
    mode: str,
    cache_root: Path = DISCOVERY_EVAL_CACHE_ROOT,
    eval_cache: SnapshotArtifactCache | None = None,
) -> EvalRunRecord:
    """Execute one TraceLens mode (`open_ended` or `legacy`) on a clean worktree for `case`."""
    repo_dir = cache_root / case.repo_name
    budget = DiscoveryBudget(
        max_symbols=24, max_callables=8, max_inputs_per_callable=32,
        max_callers_per_root=8, max_hops=3, per_job_timeout_s=8.0, total_timeout_s=35.0,
    )
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"deval_run_{case.case_id}_") as td:
        td_path = Path(td)
        if case.strip_tests:
            base_rev, head_rev = _materialize_strip_tests_repo(repo_dir, case.base_sha, case.head_sha, td_path)
            target_dir = td_path
            cleanup_wt = False
        else:
            subprocess.run(["git", "-C", str(repo_dir), "worktree", "add", "--detach", td, case.head_sha], check=True, capture_output=True)
            base_rev, head_rev = case.base_sha, case.head_sha
            target_dir = td_path
            cleanup_wt = True
        try:
            pol = ExecutionPolicy(allow_execution=False) if case.static_only else None
            if mode == "open_ended":
                res = discover_behavioural_bugs(
                    str(target_dir), base_rev=base_rev, head_rev=head_rev,
                    policy=pol, verify_patches=not case.static_only,
                    budget=budget, snapshot_cache=eval_cache,
                )
            else:
                res = run_investigation(
                    str(target_dir), base_rev=base_rev, head_rev=head_rev,
                    policy=pol, open_ended=False, verify_patches=False,
                    allow_sandboxed_propagation=False, snapshot_cache=eval_cache,
                )
            return _score_single_result(case, mode, res, time.monotonic() - t0)
        except Exception as exc:
            return EvalRunRecord(
                case_id=case.case_id, split=case.split.value, category=case.category.value,
                repo_name=case.repo_name, ground_truth=case.ground_truth.value, mode=mode,
                strict_confirmed=0, actionable_diffs=0, unresolved_diffs=0, equivalents=0,
                unknowns=0, unsupporteds=0, matched_root=False, reproducer_count=0,
                reproducer_valid_count=0, epistemic_violation=False,
                outcome_bucket="error", runtime_s=round(time.monotonic() - t0, 3), error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            if cleanup_wt:
                subprocess.run(["git", "-C", str(repo_dir), "worktree", "remove", "--force", td], check=True, capture_output=True)


def summarize_records(records: list[EvalRunRecord]) -> dict[str, Any]:
    """Compute un-inflated metrics keeping abstentions, confirmations, and reproducers separate."""
    pos = [r for r in records if r.ground_truth in (GroundTruthKind.CONFIRMED_REGRESSION.value, GroundTruthKind.ACTIONABLE_DIVERGENCE.value)]
    neg = [r for r in records if r.ground_truth in (GroundTruthKind.NON_REGRESSION.value, GroundTruthKind.NON_REGRESSION_VALIDATION.value)]
    abstain = [r for r in records if r.ground_truth == GroundTruthKind.ABSTAIN.value]

    tp_strict = sum(1 for r in pos if r.strict_confirmed > 0)
    tp_actionable = sum(1 for r in pos if r.strict_confirmed > 0 or r.actionable_diffs > 0)
    fn_pos = len(pos) - tp_actionable
    fp_strict = sum(1 for r in (neg + abstain) if r.strict_confirmed > 0)
    fp_actionable_neg = sum(1 for r in neg if r.strict_confirmed > 0 or r.actionable_diffs > 0)

    neg_equiv = sum(1 for r in neg if r.outcome_bucket == "tn_equivalent_verified")
    neg_inten = sum(1 for r in neg if r.outcome_bucket == "tn_intentional")
    neg_unk = sum(1 for r in neg if r.outcome_bucket == "unknown_abstention_on_negative")
    abstain_ok = sum(1 for r in abstain if r.outcome_bucket == "tn_abstain_correct")

    tot_repro = sum(r.reproducer_count for r in records)
    val_repro = sum(r.reproducer_valid_count for r in records)
    matched_pos = sum(1 for r in pos if (r.strict_confirmed > 0 or r.actionable_diffs > 0) and r.matched_root)
    ep_viol = sum(1 for r in records if r.epistemic_violation)
    rts = sorted(r.runtime_s for r in records)
    p95_idx = min(len(rts) - 1, math.ceil(0.95 * len(rts)) - 1) if rts else 0

    return {
        "total_cases": len(records),
        "positive_cases": len(pos),
        "negative_cases": len(neg),
        "abstention_cases": len(abstain),
        "tp_strict_confirmed": tp_strict,
        "tp_actionable_total": tp_actionable,
        "fn_missed_or_abstained_positive": fn_pos,
        "fp_confirmed_regression": fp_strict,
        "fp_actionable_on_negative": fp_actionable_neg,
        "tn_negative_equivalent": neg_equiv,
        "tn_negative_intentional": neg_inten,
        "negative_abstained_unknown": neg_unk,
        "abstention_dc8_correct": abstain_ok,
        "strict_confirmed_recall": round(tp_strict / len(pos), 4) if pos else 0.0,
        "actionable_recall": round(tp_actionable / len(pos), 4) if pos else 0.0,
        "strict_precision": round(tp_strict / (tp_strict + fp_strict), 4) if (tp_strict + fp_strict) else 1.0,
        "root_localization_rate": round(matched_pos / len(pos), 4) if pos else 0.0,
        "reproducer_count": tot_repro,
        "reproducer_valid_count": val_repro,
        "reproducer_validity_rate": round(val_repro / tot_repro, 4) if tot_repro else 0.0,
        "epistemic_violations": ep_viol,
        "errors": sum(1 for r in records if r.error),
        "median_runtime_s": round(statistics.median(rts), 3) if rts else 0.0,
        "p95_runtime_s": round(rts[p95_idx], 3) if rts else 0.0,
        "total_runtime_s": round(sum(rts), 2),
    }


def write_seal_manifest(cases: list[DiscoveryEvalCase]) -> dict[str, Any]:
    """Record frozen cryptographic checksums before executing HeldOut evaluation."""
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    manifest = {
        "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
        "protocol_sha256": hashlib.sha256(PROTOCOL_PATH.read_bytes()).hexdigest() if PROTOCOL_PATH.is_file() else "",
        "dataset_sha256": hashlib.sha256(DATASET_PATH.read_bytes()).hexdigest(),
        "counts_by_split": {s.value: sum(1 for c in cases if c.split == s) for s in EvalSplit},
        "heldout_case_ids": [c.case_id for c in cases if c.split == EvalSplit.HELD_OUT],
    }
    (ARTIFACT_DIR / "heldout_seal_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def run_evaluation() -> dict[str, Any]:
    """Verify ground truth, seal dataset, and run both Open-Ended (D1-D5) and Legacy evaluations."""
    cases = build_discovery_eval_dataset()
    gt = verify_eval_ground_truth(cases)
    if not gt["all_verified"]:
        raise RuntimeError(f"Ground truth verification failed: {[x for x in gt['cases'] if not x['verified']]}")
    seal = write_seal_manifest(cases)

    open_recs: list[EvalRunRecord] = []
    legacy_recs: list[EvalRunRecord] = []
    open_cache = SnapshotArtifactCache(max_entries=16)
    leg_cache = SnapshotArtifactCache(max_entries=16)
    for c in cases:
        open_recs.append(run_case(c, mode="open_ended", eval_cache=open_cache))
        legacy_recs.append(run_case(c, mode="legacy", eval_cache=leg_cache))

    payload: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "seal": seal,
        "ground_truth_verified": gt,
        "overall": {
            "open_ended": summarize_records(open_recs),
            "legacy": summarize_records(legacy_recs),
        },
        "by_split": {
            sp.value: {
                "open_ended": summarize_records([r for r in open_recs if r.split == sp.value]),
                "legacy": summarize_records([r for r in legacy_recs if r.split == sp.value]),
            }
            for sp in EvalSplit
        },
        "records": {
            "open_ended": [r.to_dict() for r in open_recs],
            "legacy": [r.to_dict() for r in legacy_recs],
        },
    }
    (ARTIFACT_DIR / "discovery_eval_results.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


if __name__ == "__main__":
    out = run_evaluation()
    for sp in ("dev", "val", "held_out"):
        print(f"\n=== SPLIT: {sp} ===")
        for m in ("legacy", "open_ended"):
            print(f"  {m:10s}: {json.dumps(out['by_split'][sp][m])}")
    print("\n=== OVERALL ===")
    for m in ("legacy", "open_ended"):
        print(f"  {m:10s}: {json.dumps(out['overall'][m])}")
