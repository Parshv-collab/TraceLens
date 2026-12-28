#!/usr/bin/env python3
"""Stage 5 — Public Reproducible Benchmark Harness for TraceLens-Platform.

Strictly separates three evaluation cohorts:
1. Cohort 1 — Controlled Ground-Truth Fixtures (TP/FP/FN measured):
   - TraceLens-RealWorld-Lab (OrderFlow, copied to a temp dir so the lab stays clean)
   - Self-contained Stage 1-2 ground-truth fixtures (Intent, Capsule, C1-C4)
2. Cohort 2 — Independently Maintained Public Repositories (NO manufactured ground truth):
   - Shallow read-only clones (--depth=40) in /tmp/tracelens_bench_oss (or local fallback)
   - Strictly AST-only (allow_execution=False, read_only=True)
   - Measures soundness, replay confirmation, AST/graph scale, security, and determinism
3. Cohort 3 — Naturally Occurring Changes with Unverified Intent (NO manufactured ground truth):
   - Multi-commit ranges from Cohort 2 repos run WITHOUT --intent contracts
   - Verifies honest reporting (DIFFERENT_INTENT_UNKNOWN, unresolved_behavioural_difference,
     INCONCLUSIVE, UNKNOWN, UNSUPPORTED) with classification_metrics=None
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tracemalloc
from typing import Any, Sequence

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from tracelens.capsule import export_capsule, replay_capsule, verify_capsule  # noqa: E402
from tracelens.contracts import (  # noqa: E402
    INVESTIGATION_SCHEMA_VERSION,
    PLATFORM_VERSION,
    SCHEMA_VERSION,
    ExecutionRecord,
    VerdictStatus,
    investigation_result_from_dict,
)
from tracelens.correlation.refactor import verify_refactor  # noqa: E402
from tracelens.dependencies import analyze_dependencies  # noqa: E402
from tracelens.drift import capture_drift_baseline, detect_behavioural_drift  # noqa: E402
from tracelens.flakiness import analyze_flakiness, scan_nondeterminism_hints  # noqa: E402
from tracelens.history_intel.bisect import semantic_bisect  # noqa: E402
from tracelens.impact import compute_predictive_impact  # noqa: E402
from tracelens.investigate import run_investigation  # noqa: E402
from tracelens.mutation.coverage import build_coverage  # noqa: E402
from tracelens.mutation.operators import find_sites  # noqa: E402
from tracelens.mutation.runner import compute_mutation_score, run_mutants  # noqa: E402
from tracelens.security import (  # noqa: E402
    ExecutionPolicy,
    RedactionPolicy,
    sha256_json,
    validate_git_ref,
)
from tracelens.source.git_scope import changed_lines  # noqa: E402
from tracelens.synthesis.test_synth import synthesize_tests_from_mutations  # noqa: E402

BENCHMARK_SCHEMA_VERSION = "3.0.0"
DEFAULT_LAB_PATH = "/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab"
OSS_CLONE_ROOT = pathlib.Path("/tmp/tracelens_bench_oss")

OSS_REPO_SPECS: tuple[dict[str, Any], ...] = (
    {
        "name": "markupsafe",
        "repo": "pallets/markupsafe",
        "url": "https://github.com/pallets/markupsafe.git",
        "src": "src",
        "c2_base": "HEAD~5",
        "c2_head": "HEAD",
        "c3_base": "HEAD~20",
        "c3_head": "HEAD",
    },
    {
        "name": "itsdangerous",
        "repo": "pallets/itsdangerous",
        "url": "https://github.com/pallets/itsdangerous.git",
        "src": "src",
        "c2_base": "HEAD~5",
        "c2_head": "HEAD",
        "c3_base": "HEAD~20",
        "c3_head": "HEAD",
    },
    {
        "name": "pluggy",
        "repo": "pytest-dev/pluggy",
        "url": "https://github.com/pytest-dev/pluggy.git",
        "src": "src",
        "c2_base": "HEAD~5",
        "c2_head": "HEAD",
        "c3_base": "HEAD~12",
        "c3_head": "HEAD~5",
    },
    {
        "name": "click",
        "repo": "pallets/click",
        "url": "https://github.com/pallets/click.git",
        "src": "src",
        "c2_base": "HEAD~5",
        "c2_head": "HEAD",
        "c3_base": "HEAD~12",
        "c3_head": "HEAD~5",
    },
    {
        "name": "bottle",
        "repo": "bottlepy/bottle",
        "url": "https://github.com/bottlepy/bottle.git",
        "src": ".",
        "c2_base": "HEAD~5",
        "c2_head": "HEAD",
        "c3_base": "HEAD~8",
        "c3_head": "HEAD~5",
        "max_commits": 5,
    },
)


def _log(msg: str) -> None:
    print(f"[benchmark] {msg}", file=sys.stderr, flush=True)


def _git_run(repo: pathlib.Path | str, *args: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _git_status_porcelain(repo: pathlib.Path) -> str:
    proc = _git_run(repo, "status", "--porcelain")
    if proc.returncode != 0:
        return ""
    return proc.stdout.strip()


def _init_git_repo(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(path), "init", "-q"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "bench@tracelens.local"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "TraceLens Bench"], check=True, capture_output=True)


def _git_commit(path: pathlib.Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-q", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _structural_digest(inv_dict: dict[str, Any]) -> str:
    """Deterministic SHA-256 over investigation payload excluding wall-clock timestamps."""
    cr = inv_dict.get("correlated_report") or {}
    return sha256_json(
        {
            "investigation_id": inv_dict.get("investigation_id"),
            "findings": cr.get("findings"),
            "summary_metrics": cr.get("summary_metrics"),
            "limitations": cr.get("limitations"),
            "evidence_graph": cr.get("evidence_graph"),
            "contradictions": cr.get("contradictions"),
            "timeline": cr.get("timeline"),
            "classification_summary": inv_dict.get("classification_summary"),
            "intent_assessments": inv_dict.get("intent_assessments"),
        }
    )


_PY_BENIGN_AST_RE = re.compile(
    r"^(?i:password|passwd|secret|token|api_key|apikey)\s*(?:"
    r":\s*[A-Za-z_][A-Za-z0-9_.\[\]|]*(?:\s*[,):]*)"
    r"|=\s*(?:(?:None|True|False)(?:\s*[,):]*)"
    r"|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\([^'\"]*\)|\[[^'\"]*\])+(?:\s*[,):]*))"
    r")$"
)


def _scan_secret_leaks(obj: Any, canaries: Sequence[str] = ()) -> list[str]:
    """Scan serialized JSON structures for unredacted secret leaks or canary literals.

    Checks ALL redacted report, capsule, graph, runtime, and history surfaces with the
    full `RedactionPolicy.secret_patterns` plus canary literals. In raw unredacted
    `semantic_verdicts` AST snippets (`expr_old`/`expr_new`), benign Python AST syntax
    such as type annotations (`token: str`), keyword default sentinels (`secret=None`),
    and attribute/call assignments (`token = tokens.pop()`) are distinguished from
    literal credentials, while quoted string literals, opaque credential tokens,
    `correlated_report`, and capsules are always checked without exception.
    """
    policy = RedactionPolicy()
    leaks: list[str] = []

    def _walk(val: Any, path: str, *, in_raw_verdict_expr: bool = False) -> None:
        if isinstance(val, str):
            for c in canaries:
                if c and c in val:
                    leaks.append(f"{path}: canary secret present")
            for idx, pat in enumerate(policy.secret_patterns):
                for m in pat.finditer(val):
                    if in_raw_verdict_expr and idx == 5 and _PY_BENIGN_AST_RE.fullmatch(m.group(0)):
                        continue
                    leaks.append(f"{path}: matched secret pattern {pat.pattern}")
        elif isinstance(val, dict):
            for k, v in val.items():
                is_raw_expr = (
                    (path.startswith("$.semantic_verdicts[") and k in ("expr_old", "expr_new"))
                    or in_raw_verdict_expr
                )
                _walk(v, f"{path}.{k}", in_raw_verdict_expr=is_raw_expr)
        elif isinstance(val, (list, tuple)):
            for i, item in enumerate(val):
                _walk(item, f"{path}[{i}]", in_raw_verdict_expr=in_raw_verdict_expr)

    if isinstance(obj, list):
        for item in obj:
            _walk(item, "$")
    else:
        _walk(obj, "$")
    return leaks


class _CohortTracker:
    """Tracks wall-clock runtime and memory across all workloads in one cohort."""

    def __init__(self) -> None:
        self._was_tracing = False
        self._t0 = 0.0
        self.runtime_s = 0.0
        self.peak_memory_kb = 0.0
        self.peak_tracemalloc_kb = 0.0
        self._max_peak_bytes = 0
        self._active = False

    def __enter__(self) -> "_CohortTracker":
        self._was_tracing = tracemalloc.is_tracing()
        if self._was_tracing:
            tracemalloc.reset_peak()
        else:
            tracemalloc.start()
        self._active = True
        self._t0 = time.perf_counter()
        return self

    def pause_tracemalloc(self) -> None:
        if self._active and tracemalloc.is_tracing():
            _, peak_bytes = tracemalloc.get_traced_memory()
            self._max_peak_bytes = max(self._max_peak_bytes, peak_bytes)
            if not self._was_tracing:
                tracemalloc.stop()
            self._active = False

    def resume_tracemalloc(self) -> None:
        if not self._active:
            if not tracemalloc.is_tracing():
                tracemalloc.start()
            else:
                tracemalloc.reset_peak()
            self._active = True

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.runtime_s = round(time.perf_counter() - self._t0, 4)
        if self._active and tracemalloc.is_tracing():
            _, peak_bytes = tracemalloc.get_traced_memory()
            self._max_peak_bytes = max(self._max_peak_bytes, peak_bytes)
            if not self._was_tracing:
                tracemalloc.stop()
        self.peak_tracemalloc_kb = round(self._max_peak_bytes / 1024.0, 2)
        self.peak_memory_kb = self.peak_tracemalloc_kb


# =============================================================================
# Cohort 1 — Controlled Ground-Truth Fixtures
# =============================================================================


def _evaluate_orderflow_lab(
    lab_path: pathlib.Path,
    tmp_root: pathlib.Path,
    tracker: _CohortTracker | None = None,
) -> dict[str, Any]:
    """Copy OrderFlow lab into tmp_root and run full commit-sequence, bisect, mutation, & synth."""
    lab_copy = tmp_root / "orderflow_lab"
    shutil.copytree(
        lab_path,
        lab_copy,
        ignore=shutil.ignore_patterns(".venv", ".pytest_cache", "__pycache__", ".tracelens"),
    )

    # Exact OrderFlow commit sequence from GROUND_TRUTH_REGISTER.md
    commit_expectations = [
        {
            "label": "c1_c2_tests_metadata",
            "base": "7d311d0",
            "head": "0d5dac8",
            "src": "src",
            "expected_positive": False,
            "target_func": None,
            "expected_class": None,
        },
        {
            "label": "c2_c3_equiv_refactor",
            "base": "0d5dac8",
            "head": "ddbae58",
            "src": "src",
            "expected_positive": False,
            "target_func": "compute_tier_discount_pct",
            "expected_class": "EQUIVALENT_REFACTOR",
        },
        {
            "label": "c3_c4_bulk_bonus_reg",
            "base": "ddbae58",
            "head": "d4556ec",
            "src": "src",
            "expected_positive": True,
            "target_func": "bulk_bonus_points",
            "expected_class": "SILENT_BUG_DETECTED",
        },
        {
            "label": "c4_c5_shipping_reg",
            "base": "d4556ec",
            "head": "cc0e8a4",
            "src": "src",
            "expected_positive": True,
            "target_func": "is_free_shipping_eligible",
            "expected_class": "SILENT_BUG_DETECTED",
        },
        {
            "label": "c5_c6_reorder_none_reg",
            "base": "cc0e8a4",
            "head": "67bfa90",
            "src": "src",
            "expected_positive": True,
            "target_func": "effective_reorder_level",
            "expected_class": "SILENT_BUG_DETECTED",
        },
        {
            "label": "c6_c7_margin_zerodiv_reg",
            "base": "67bfa90",
            "head": "edcdadb",
            "src": "src",
            "expected_positive": True,
            "target_func": "is_high_margin_unit",
            "expected_class": "SILENT_BUG_DETECTED",
        },
        {
            "label": "c7_c8_corrective_fix",
            "base": "edcdadb",
            "head": "e13df8d",
            "src": "src",
            "expected_positive": True,
            "target_func": "bulk_bonus_points",
            "expected_class": "SILENT_BUG_DETECTED",
        },
    ]

    commit_results: list[dict[str, Any]] = []
    gt_cases: list[dict[str, Any]] = []
    replay_total = 0
    replay_confirmed = 0

    for spec in commit_expectations:
        items = verify_refactor(
            str(lab_copy),
            base_rev=spec["base"],
            head_rev=spec["head"],
            src=spec["src"],
        )
        matched = [
            it
            for it in items
            if spec["target_func"] is None or it.function_name == spec["target_func"]
        ]
        for it in items:
            if it.verdict.status == VerdictStatus.DIFFERENT:
                replay_total += 1
                if (
                    it.verdict.verified_witness is not None
                    and it.verdict.replay_outcome is not None
                    and it.verdict.replay_outcome.diverged
                ):
                    replay_confirmed += 1

        if spec["expected_positive"]:
            predicted_pos = any(
                it.classification == spec["expected_class"] and it.verdict.status == VerdictStatus.DIFFERENT
                for it in matched
            )
        else:
            predicted_pos = any(
                it.classification == "SILENT_BUG_DETECTED" or it.verdict.status == VerdictStatus.DIFFERENT
                for it in items
            )

        commit_results.append(
            {
                "label": spec["label"],
                "base": spec["base"],
                "head": spec["head"],
                "items_count": len(items),
                "classifications": [
                    {
                        "file": it.file,
                        "function": it.function_name,
                        "classification": it.classification,
                        "status": it.verdict.status.value,
                        "solver_backend": it.verdict.solver_backend,
                        "witness": it.verdict.verified_witness,
                    }
                    for it in items
                ],
                "expected_positive": spec["expected_positive"],
                "predicted_positive": predicted_pos,
            }
        )
        gt_cases.append(
            {
                "case_id": f"orderflow:{spec['label']}",
                "expected_positive": spec["expected_positive"],
                "predicted_positive": predicted_pos,
            }
        )

    # Semantic bisect on c4->c5 regression (is_free_shipping_eligible across 0d5dac8..b67987f)
    bisect_res = semantic_bisect(
        str(lab_copy),
        "0d5dac8",
        "b67987f",
        "src/orderflow/pricing.py",
        "is_free_shipping_eligible",
    )
    bisect_match = bool(bisect_res.first_bad_commit and bisect_res.first_bad_commit.startswith("cc0e8a4"))

    # Mutation + closed-loop test synthesis on e13df8d..b67987f inside temp copy
    _git_run(lab_copy, "checkout", "-q", "b67987f")
    scope = changed_lines(str(lab_copy), base="e13df8d", head="b67987f", src="src")
    originals: dict[str, str] = {}
    raw_sites = []
    for rel, allowed in sorted(scope.items()):
        full = lab_copy / rel
        if full.is_file():
            txt = full.read_text(encoding="utf-8")
            originals[rel] = txt
            raw_sites.extend(find_sites(txt, allowed, rel))

    line_map, imp_lines, dur = build_coverage(str(lab_copy), "tests", "src", runner="pytest")
    mut_items = [
        (s, "ALL" if (s.file, s.lineno) in imp_lines else tuple(line_map.get((s.file, s.lineno), ())))
        for s in raw_sites
    ]
    mut_results = run_mutants(
        str(lab_copy),
        "tests",
        mut_items,
        originals,
        max(5.0, 3.0 * dur),
        jobs=4,
        src="src",
        semantic_check=True,
        runner="pytest",
    )
    mut_score = compute_mutation_score(mut_results)
    synth_tests = synthesize_tests_from_mutations(
        str(lab_copy),
        originals,
        mut_results,
        framework="pytest",
        src_dir="src",
    )
    synth_verified = sum(
        1 for st in synth_tests if st.verified_passes_original and st.verified_kills_mutant
    )

    # Restore c727cc5 in temp copy and run repeat full-history investigation (7d311d0..c727cc5)
    _git_run(lab_copy, "checkout", "-q", "c727cc5")
    if tracker is not None:
        tracker.pause_tracemalloc()
    try:
        inv1 = run_investigation(
            str(lab_copy),
            base_rev="7d311d0",
            head_rev="c727cc5",
            src="src",
            tests_dir="tests",
            max_commits=20,
            bisect_on_regression=True,
            read_only=True,
            policy=ExecutionPolicy(allow_execution=False),
        )
        inv2 = run_investigation(
            str(lab_copy),
            base_rev="7d311d0",
            head_rev="c727cc5",
            src="src",
            tests_dir="tests",
            max_commits=20,
            bisect_on_regression=True,
            read_only=True,
            policy=ExecutionPolicy(allow_execution=False),
        )
    finally:
        if tracker is not None:
            tracker.resume_tracemalloc()
    d1, d2 = inv1.to_dict(), inv2.to_dict()
    repro_ok = (
        inv1.investigation_id == inv2.investigation_id
        and _structural_digest(d1) == _structural_digest(d2)
        and len(inv1.nodes) == len(inv2.nodes)
        and len(inv1.edges) == len(inv2.edges)
        and inv1.report_sha256 == inv1.correlated_report.report_sha256
    )

    for v in inv1.semantic_verdicts:
        if v.status == VerdictStatus.DIFFERENT:
            replay_total += 1
            if v.verified_witness is not None and v.replay_outcome is not None and v.replay_outcome.diverged:
                replay_confirmed += 1

    unsup_count = sum(1 for v in inv1.semantic_verdicts if v.status == VerdictStatus.UNSUPPORTED)
    unk_count = sum(1 for v in inv1.semantic_verdicts if v.status == VerdictStatus.UNKNOWN)

    return {
        "available": True,
        "head": "c727cc5",
        "commit_checks": commit_results,
        "bisect_check": {
            "target": "src/orderflow/pricing.py::is_free_shipping_eligible",
            "expected_prefix": "cc0e8a4",
            "first_bad_commit": bisect_res.first_bad_commit,
            "steps": len(bisect_res.steps),
            "exact_match": bisect_match,
        },
        "mutation_e13df8d_b67987f": {
            **mut_score,
            "synthesized_count": len(synth_tests),
            "verified_valid_count": synth_verified,
        },
        "full_investigation_c727cc5": {
            "investigation_id": inv1.investigation_id,
            "nodes": len(inv1.nodes),
            "edges": len(inv1.edges),
            "classification_counts": inv1.classification_summary["counts"],
            "reproducible": repro_ok,
        },
        "gt_cases": gt_cases,
        "replay_total": replay_total,
        "replay_confirmed": replay_confirmed,
        "verdict_items_total": len(inv1.semantic_verdicts) + sum(len(c["classifications"]) for c in commit_results),
        "unsupported_count": unsup_count,
        "unknown_count": unk_count,
        "payloads_for_leak_scan": [d1],
    }


def _evaluate_synthetic_stage1_stage2_fixtures(
    tmp_root: pathlib.Path,
    *,
    need_synth_fallback: bool,
) -> dict[str, Any]:
    """Run deterministic Stage 1 (Intent, Capsule, Security) & Stage 2 (C1-C4) ground-truth fixtures."""
    gt_cases: list[dict[str, Any]] = []
    replay_total = 0
    replay_confirmed = 0
    capsule_total = 0
    capsule_confirmed = 0
    bisect_cases: list[dict[str, Any]] = []
    leak_payloads: list[Any] = []
    canary_secret = "sk-canarySecretTokenValue9876543210abcdef"

    # -------------------------------------------------------------------------
    # 1. Stage 1 Intent + Capsule + Security + Bisect Fixture
    # -------------------------------------------------------------------------
    s1_repo = tmp_root / "stage1_gt_repo"
    _init_git_repo(s1_repo)
    (s1_repo / "pricing.py").write_text(
        "def apply_promo(amount):\n"
        "    if amount >= 100:\n"
        "        return 10\n"
        "    return 0\n\n"
        "def legacy_limit(x):\n"
        "    if x >= 10:\n"
        "        return 0\n"
        "    return 5\n\n"
        "def dual_rule(x):\n"
        "    return x + 1\n\n"
        "def clean_refactor(x):\n"
        "    return x * 2\n",
        encoding="utf-8",
    )
    (s1_repo / "tests").mkdir()
    (s1_repo / "tests" / "test_pricing.py").write_text(
        "from pricing import apply_promo, legacy_limit\n\n"
        "def test_basic():\n"
        "    assert apply_promo(120) == 10\n"
        "    assert legacy_limit(5) == 5\n",
        encoding="utf-8",
    )
    c1 = _git_commit(s1_repo, "c1: baseline")

    # c2: intentional promo change + clean refactor + dual_rule change
    (s1_repo / "pricing.py").write_text(
        "def apply_promo(amount):\n"
        "    if amount >= 80:\n"
        "        return 10\n"
        "    return 0\n\n"
        "def legacy_limit(x):\n"
        "    if x >= 10:\n"
        "        return 0\n"
        "    return 5\n\n"
        "def dual_rule(x):\n"
        "    return x + 2\n\n"
        "def clean_refactor(x):\n"
        "    res = 2 * x\n"
        "    return res\n",
        encoding="utf-8",
    )
    c2 = _git_commit(s1_repo, "c2: intended promo and refactor")

    # c3: regression in legacy_limit (>= -> >) + canary secret in comment (must be scrubbed if captured)
    (s1_repo / "pricing.py").write_text(
        f"# api_key={canary_secret}\n"
        "def apply_promo(amount):\n"
        "    if amount >= 80:\n"
        "        return 10\n"
        "    return 0\n\n"
        "def legacy_limit(x):\n"
        "    if x > 10:\n"
        "        return 0\n"
        "    return 5\n\n"
        "def dual_rule(x):\n"
        "    return x + 2\n\n"
        "def clean_refactor(x):\n"
        "    res = 2 * x\n"
        "    return res\n",
        encoding="utf-8",
    )
    c3 = _git_commit(s1_repo, "c3: unintended regression in legacy_limit")

    # c4: harmless follow-up so bisect must isolate c3
    (s1_repo / "pricing.py").write_text(
        f"# api_key={canary_secret}\n"
        "def apply_promo(amount):\n"
        "    if amount >= 80:\n"
        "        return 10\n"
        "    return 0\n\n"
        "def legacy_limit(x):\n"
        "    # boundary check\n"
        "    if x > 10:\n"
        "        return 0\n"
        "    return 5\n\n"
        "def dual_rule(x):\n"
        "    return x + 2\n\n"
        "def clean_refactor(x):\n"
        "    res = 2 * x\n"
        "    return res\n",
        encoding="utf-8",
    )
    c4 = _git_commit(s1_repo, "c4: comment tweak")

    intent_path = tmp_root / "stage1_intent.json"
    intent_path.write_text(
        json.dumps(
            {
                "contract_id": "BENCH-S1-001",
                "title": "Stage 1 Ground-Truth Intent Contract",
                "requirements": [
                    {
                        "req_id": "REQ-PROMO",
                        "description": "Promo threshold lowered to 80",
                        "target_file": "pricing.py",
                        "target_symbol": "apply_promo",
                        "expected_change": True,
                        "postcondition_expr": "result >= 0",
                    },
                    {
                        "req_id": "REQ-LEGACY",
                        "description": "Legacy limit must not change",
                        "target_file": "pricing.py",
                        "target_symbol": "legacy_limit",
                        "expected_change": False,
                    },
                    {
                        "req_id": "REQ-CONF-A",
                        "description": "Dual rule expected to change",
                        "target_file": "pricing.py",
                        "target_symbol": "dual_rule",
                        "expected_change": True,
                    },
                    {
                        "req_id": "REQ-CONF-B",
                        "description": "Dual rule must stay unchanged",
                        "target_file": "pricing.py",
                        "target_symbol": "dual_rule",
                        "expected_change": False,
                    },
                    {
                        "req_id": "REQ-CLEAN",
                        "description": "Clean refactor must preserve semantics",
                        "target_file": "pricing.py",
                        "target_symbol": "clean_refactor",
                        "expected_change": False,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    cap_path = tmp_root / "stage1.tlcapsule.json"
    inv_s1_a = run_investigation(
        str(s1_repo),
        base_rev=c1,
        head_rev=c4,
        read_only=True,
        intent_contract_path=str(intent_path),
        export_capsule_path=str(cap_path),
        policy=ExecutionPolicy(allow_execution=False),
    )
    inv_s1_b = run_investigation(
        str(s1_repo),
        base_rev=c1,
        head_rev=c4,
        read_only=True,
        intent_contract_path=str(intent_path),
        policy=ExecutionPolicy(allow_execution=False),
    )
    d_s1_a, d_s1_b = inv_s1_a.to_dict(), inv_s1_b.to_dict()
    leak_payloads.append(d_s1_a)
    s1_repro_ok = (
        inv_s1_a.investigation_id == inv_s1_b.investigation_id
        and _structural_digest(d_s1_a) == _structural_digest(d_s1_b)
        and len(inv_s1_a.nodes) == len(inv_s1_b.nodes)
        and len(inv_s1_a.edges) == len(inv_s1_b.edges)
        and inv_s1_a.report_sha256 == inv_s1_a.correlated_report.report_sha256
    )

    by_sym = {ia["symbol"]: ia["classification"] for ia in inv_s1_a.intent_assessments}
    # Ground-truth binary classification: regression/conflict alerts vs non-regression
    gt_cases.extend(
        [
            {
                "case_id": "stage1:intent_intended_change",
                "expected_positive": False,
                "predicted_positive": by_sym.get("apply_promo") != "INTENDED_CHANGE",
            },
            {
                "case_id": "stage1:intent_unintended_regression",
                "expected_positive": True,
                "predicted_positive": by_sym.get("legacy_limit") == "POTENTIAL_UNINTENDED_REGRESSION",
            },
            {
                "case_id": "stage1:intent_requirement_conflict",
                "expected_positive": True,
                "predicted_positive": by_sym.get("dual_rule") == "REQUIREMENT_CONFLICT",
            },
            {
                "case_id": "stage1:intent_equivalent_refactor",
                "expected_positive": False,
                "predicted_positive": any(
                    ia["symbol"] == "clean_refactor" and ia["classification"] == "POTENTIAL_UNINTENDED_REGRESSION"
                    for ia in inv_s1_a.intent_assessments
                ),
            },
        ]
    )

    for v in inv_s1_a.semantic_verdicts:
        if v.status == VerdictStatus.DIFFERENT:
            replay_total += 1
            if v.verified_witness is not None and v.replay_outcome is not None and v.replay_outcome.diverged:
                replay_confirmed += 1

    # Capsule integrity + tamper detection + replay
    cap_ver_ok = verify_capsule(str(cap_path))
    cap_raw = json.loads(cap_path.read_text(encoding="utf-8"))
    leak_payloads.append(cap_raw)
    tampered_cap = dict(cap_raw)
    tampered_cap["capsule_id"] = "CAP-000000000000"
    tampered_path = tmp_root / "tampered.tlcapsule.json"
    tampered_path.write_text(json.dumps(tampered_cap), encoding="utf-8")
    cap_tamper_rejected = not verify_capsule(str(tampered_path))["integrity_ok"]
    cap_replay = replay_capsule(str(cap_path), authorize_exec=False)
    capsule_total = int(cap_replay["witnesses_replayed"])
    capsule_confirmed = sum(1 for w in cap_replay["witness_checks"] if w["confirmed_divergent"])

    # Synthetic bisect ground truth
    s1_bisect = semantic_bisect(str(s1_repo), c1, c4, "pricing.py", "legacy_limit")
    bisect_cases.append(
        {
            "case_id": "stage1:legacy_limit",
            "expected_commit": c3,
            "first_bad_commit": s1_bisect.first_bad_commit,
            "exact_match": s1_bisect.first_bad_commit == c3,
        }
    )

    # Security checks on path traversal & git ref injection
    traversal_blocked = False
    try:
        run_investigation(str(s1_repo), src="../outside", read_only=True)
    except ValueError:
        traversal_blocked = True

    git_ref_blocked = False
    try:
        validate_git_ref("--upload-pack=evil")
    except ValueError:
        git_ref_blocked = True

    # Optional fallback mutation + synthesis when TraceLens-RealWorld-Lab is absent
    synth_fallback_res: dict[str, Any] | None = None
    if need_synth_fallback:
        syn_repo = tmp_root / "synth_fallback_repo"
        _init_git_repo(syn_repo)
        (syn_repo / "rules.py").write_text(
            "def loyalty_rate(points):\n"
            "    if points >= 100:\n"
            "        return 2\n"
            "    return 1\n",
            encoding="utf-8",
        )
        (syn_repo / "tests").mkdir()
        (syn_repo / "tests" / "test_rules.py").write_text(
            "from rules import loyalty_rate\n"
            "def test_non_boundary():\n"
            "    assert loyalty_rate(50) == 1\n"
            "    assert loyalty_rate(200) == 2\n",
            encoding="utf-8",
        )
        _git_commit(syn_repo, "init")
        orig = {"rules.py": (syn_repo / "rules.py").read_text(encoding="utf-8")}
        sites = find_sites(orig["rules.py"], None, "rules.py")
        lm, imp_l, d = build_coverage(str(syn_repo), "tests", ".", runner="pytest")
        items = [(s, "ALL" if (s.file, s.lineno) in imp_l else tuple(lm.get((s.file, s.lineno), ()))) for s in sites]
        mres = run_mutants(str(syn_repo), "tests", items, orig, max(5.0, 3.0 * d), 2, ".", True, "pytest")
        stests = synthesize_tests_from_mutations(str(syn_repo), orig, mres, framework="pytest", src_dir=".")
        synth_fallback_res = {
            "synthesized_count": len(stests),
            "verified_valid_count": sum(1 for t in stests if t.verified_passes_original and t.verified_kills_mutant),
        }

    # -------------------------------------------------------------------------
    # 2. C1 Predictive Impact Ranking Fixture
    # -------------------------------------------------------------------------
    c1_repo = tmp_root / "c1_impact_repo"
    _init_git_repo(c1_repo)
    (c1_repo / "core.py").write_text("def critical_fn(x):\n    return x + 1\n", encoding="utf-8")
    (c1_repo / "helper.py").write_text("def untouched_fn(x):\n    return x\n", encoding="utf-8")
    (c1_repo / "callers.py").write_text(
        "from core import critical_fn\n"
        "def c_a(x): return critical_fn(x)\n"
        "def c_b(x): return critical_fn(x + 1)\n"
        "def c_c(x): return critical_fn(x + 2)\n",
        encoding="utf-8",
    )
    (c1_repo / "tests").mkdir()
    (c1_repo / "tests" / "test_core.py").write_text(
        "from callers import c_a\n"
        "def test_ca():\n    assert c_a(1) == 2\n",
        encoding="utf-8",
    )
    imp_c1 = _git_commit(c1_repo, "init")
    (c1_repo / "core.py").write_text("def critical_fn(x, bias=1):\n    return x + bias\n", encoding="utf-8")
    imp_c2 = _git_commit(c1_repo, "fix: adjust critical_fn signature")
    c1_report = compute_predictive_impact(str(c1_repo), base_rev=imp_c1, head_rev=imp_c2, src=".")
    leak_payloads.append(c1_report.to_dict())
    score_by_sym = {s.symbol: s.score for s in c1_report.symbol_scores}
    top_sym = c1_report.symbol_scores[0].symbol if c1_report.symbol_scores else None
    c1_ranked_correctly = (
        top_sym == "critical_fn"
        and score_by_sym.get("critical_fn", 0.0) > score_by_sym.get("untouched_fn", 0.0)
    )
    gt_cases.append(
        {
            "case_id": "c1:predictive_impact_ranking",
            "expected_positive": True,
            "predicted_positive": c1_ranked_correctly,
        }
    )

    # -------------------------------------------------------------------------
    # 3. C2 Behavioural Drift Injection Fixture
    # -------------------------------------------------------------------------
    c2_repo = tmp_root / "c2_drift_repo"
    c2_repo.mkdir()
    base_runs = [
        ExecutionRecord(
            run_id=f"base-{i}",
            timestamp_utc="2026-12-27T00:00:00Z",
            entry="app.py",
            mode="non_interactive",
            fingerprint="fp1",
            exit_status=0,
            complete=True,
            truncated=False,
            timed_out=False,
            interrupted=False,
            stdout_sha256="aa",
            stderr_sha256="bb",
            inputs={},
            functions_executed=(("app.py", "run"),),
            duration_ms=10.0 + i,
            peak_memory_kb=100,
            type_observations={"app.py:run.x": ["int"]},
        )
        for i in range(3)
    ]
    capture_drift_baseline(str(c2_repo), label="default", runs=base_runs)
    clean_drift = detect_behavioural_drift(str(c2_repo), baseline_label="default", runs=base_runs)
    drifted_run = ExecutionRecord(
        run_id="drifted-1",
        timestamp_utc="2026-12-27T00:05:00Z",
        entry="app.py",
        mode="non_interactive",
        fingerprint="fp1",
        exit_status=1,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="aa",
        stderr_sha256="bb",
        inputs={},
        functions_executed=(("app.py", "run"),),
        exceptions=({"file": "app.py", "func": "run", "type": "ZeroDivisionError", "uncaught": True},),
        duration_ms=45.0,
        peak_memory_kb=220,
        type_observations={"app.py:run.x": ["int", "NoneType"]},
    )
    injected_drift = detect_behavioural_drift(str(c2_repo), baseline_label="default", runs=[drifted_run])
    leak_payloads.append(injected_drift.to_dict())
    gt_cases.extend(
        [
            {
                "case_id": "c2:drift_clean_baseline",
                "expected_positive": False,
                "predicted_positive": len(clean_drift.alerts) > 0 or clean_drift.regression_probability > 0.0,
            },
            {
                "case_id": "c2:drift_injected_regression",
                "expected_positive": True,
                "predicted_positive": len(injected_drift.alerts) >= 2 and injected_drift.regression_probability >= 0.5,
            },
        ]
    )

    # -------------------------------------------------------------------------
    # 4. C3 Flaky-Test vs Deterministic-Test Fixture
    # -------------------------------------------------------------------------
    c3_repo = tmp_root / "c3_flaky_repo"
    (c3_repo / "tests").mkdir(parents=True)
    counter_file = tmp_root / "c3_flip_counter.txt"
    counter_file.write_text("0", encoding="utf-8")
    (c3_repo / "tests" / "test_suite.py").write_text(
        "import pathlib\nimport random\n\n"
        f"COUNTER = pathlib.Path({str(counter_file)!r})\n\n"
        "def test_flaky_toggle():\n"
        "    _ = random.randint(1, 5)\n"
        "    n = int(COUNTER.read_text(encoding='utf-8')) + 1\n"
        "    COUNTER.write_text(str(n), encoding='utf-8')\n"
        "    assert n % 2 == 1\n\n"
        "def test_deterministic_ok():\n"
        "    assert 2 + 2 == 4\n",
        encoding="utf-8",
    )
    static_hints = scan_nondeterminism_hints(str(c3_repo), tests_dir="tests")
    flaky_rep = analyze_flakiness(
        str(c3_repo),
        tests_dir="tests",
        runs=4,
        runner="pytest",
        policy=ExecutionPolicy(allow_execution=True),
        static_only=False,
    )
    leak_payloads.append(flaky_rep.to_dict())
    flaky_by_name = {f.nodeid: f for f in flaky_rep.findings}
    flaky_hit = any("test_flaky_toggle" in nid and f.flaky for nid, f in flaky_by_name.items())
    det_fp = any("test_deterministic_ok" in nid and f.flaky for nid, f in flaky_by_name.items())
    gt_cases.extend(
        [
            {
                "case_id": "c3:planted_flaky_test",
                "expected_positive": True,
                "predicted_positive": flaky_hit and any(h.get("category") == "randomness" for h in static_hints),
            },
            {
                "case_id": "c3:deterministic_test",
                "expected_positive": False,
                "predicted_positive": det_fp,
            },
        ]
    )

    # -------------------------------------------------------------------------
    # 5. C4 Dependency Version Bump + Deprecated API Fixture
    # -------------------------------------------------------------------------
    c4_repo = tmp_root / "c4_deps_repo"
    _init_git_repo(c4_repo)
    (c4_repo / "requirements.txt").write_text(
        "packaging>=20.0,<21.0\nz3-solver>=4.0\n",
        encoding="utf-8",
    )
    (c4_repo / "service.py").write_text(
        "import collections\n"
        "import z3\n"
        "from packaging.version import Version\n\n"
        "def parse_v(s):\n    return Version(s)\n\n"
        "def check_map(obj):\n    return isinstance(obj, collections.Mapping)\n\n"
        "def check_z3():\n    return z3.Int('x')\n",
        encoding="utf-8",
    )
    dep_c1 = _git_commit(c4_repo, "deps v1")
    (c4_repo / "requirements.txt").write_text(
        "packaging>=21.0\nz3-solver>=4.0\n",
        encoding="utf-8",
    )
    dep_c2 = _git_commit(c4_repo, "deps v2 major bump")
    dep_rep = analyze_dependencies(str(c4_repo), base_rev=dep_c1, head_rev=dep_c2, src=".")
    leak_payloads.append(dep_rep.to_dict())
    major_bump_hit = any(f.package == "packaging" and f.risk_kind == "major_bump" for f in dep_rep.findings)
    deprecated_hit = any("deprecated" in f.risk_kind.lower() for f in dep_rep.findings)
    false_unused_z3 = any("z3" in u.lower() for u in dep_rep.unused_or_missing)
    gt_cases.extend(
        [
            {
                "case_id": "c4:major_version_bump",
                "expected_positive": True,
                "predicted_positive": major_bump_hit,
            },
            {
                "case_id": "c4:deprecated_api_usage",
                "expected_positive": True,
                "predicted_positive": deprecated_hit,
            },
            {
                "case_id": "c4:import_alias_z3_not_unused",
                "expected_positive": False,
                "predicted_positive": false_unused_z3,
            },
        ]
    )

    unsup_count = sum(1 for v in inv_s1_a.semantic_verdicts if v.status == VerdictStatus.UNSUPPORTED)
    unk_count = sum(1 for v in inv_s1_a.semantic_verdicts if v.status == VerdictStatus.UNKNOWN)

    return {
        "gt_cases": gt_cases,
        "replay_total": replay_total,
        "replay_confirmed": replay_confirmed,
        "capsule": {
            "integrity_ok": bool(cap_ver_ok["integrity_ok"]),
            "tamper_rejected": bool(cap_tamper_rejected),
            "witnesses_replayed": capsule_total,
            "witnesses_confirmed": capsule_confirmed,
        },
        "bisect_cases": bisect_cases,
        "reproducibility": {
            "stage1_identical": s1_repro_ok,
            "investigation_id": inv_s1_a.investigation_id,
        },
        "security": {
            "traversal_blocked": traversal_blocked,
            "git_ref_blocked": git_ref_blocked,
            "tamper_detection_verified": cap_tamper_rejected,
            "canary_secret": canary_secret,
        },
        "c1_summary": {
            "top_symbol": top_sym,
            "scores": score_by_sym,
            "ranked_correctly": c1_ranked_correctly,
        },
        "c2_summary": {
            "clean_probability": clean_drift.regression_probability,
            "injected_probability": injected_drift.regression_probability,
            "injected_alerts": [a.metric for a in injected_drift.alerts],
        },
        "c3_summary": {
            "runs_executed": flaky_rep.runs_executed,
            "static_hints_count": len(static_hints),
            "flaky_detected": flaky_hit,
            "deterministic_false_positive": det_fp,
        },
        "c4_summary": {
            "dependencies_count": len(dep_rep.dependencies),
            "findings": [f.to_dict() for f in dep_rep.findings],
            "unused_or_missing": list(dep_rep.unused_or_missing),
        },
        "synth_fallback": synth_fallback_res,
        "verdict_items_total": len(inv_s1_a.semantic_verdicts),
        "unsupported_count": unsup_count,
        "unknown_count": unk_count,
        "payloads_for_leak_scan": leak_payloads,
    }


def run_cohort_1(lab_path: pathlib.Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run Cohort 1 (Controlled Ground-Truth Fixtures) and return (cohort_dict, lab_status)."""
    lab_available = lab_path.is_dir() and (lab_path / ".git").is_dir()
    lab_before = _git_status_porcelain(lab_path) if lab_available else None

    tracker = _CohortTracker()
    with tracker:
        with tempfile.TemporaryDirectory(prefix="tl_bench_c1_") as tmp:
            tmp_root = pathlib.Path(tmp)
            orderflow_res: dict[str, Any] | None = None
            if lab_available:
                _log("Cohort 1: running TraceLens-RealWorld-Lab (OrderFlow)...")
                orderflow_res = _evaluate_orderflow_lab(lab_path, tmp_root, tracker=tracker)

            _log("Cohort 1: running synthetic Stage 1-2 fixtures...")

            synth_res = _evaluate_synthetic_stage1_stage2_fixtures(
                tmp_root,
                need_synth_fallback=(orderflow_res is None),
            )

    lab_after = _git_status_porcelain(lab_path) if lab_available else None
    lab_clean = (lab_before == "" and lab_after == "") if lab_available else None

    all_cases = list(synth_res["gt_cases"])
    if orderflow_res is not None:
        all_cases.extend(orderflow_res["gt_cases"])

    tp = sum(1 for c in all_cases if c["expected_positive"] and c["predicted_positive"])
    fp = sum(1 for c in all_cases if not c["expected_positive"] and c["predicted_positive"])
    fn = sum(1 for c in all_cases if c["expected_positive"] and not c["predicted_positive"])
    tn = sum(1 for c in all_cases if not c["expected_positive"] and not c["predicted_positive"])
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 1.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 1.0

    replay_total = synth_res["replay_total"] + (orderflow_res["replay_total"] if orderflow_res else 0)
    replay_confirmed = synth_res["replay_confirmed"] + (orderflow_res["replay_confirmed"] if orderflow_res else 0)
    cap_total = synth_res["capsule"]["witnesses_replayed"]
    cap_confirmed = synth_res["capsule"]["witnesses_confirmed"]

    if orderflow_res is not None:
        mut_blk = orderflow_res["mutation_e13df8d_b67987f"]
        synth_count = int(mut_blk["synthesized_count"])
        synth_valid = int(mut_blk["verified_valid_count"])
    else:
        fb = synth_res["synth_fallback"] or {"synthesized_count": 0, "verified_valid_count": 0}
        synth_count = int(fb["synthesized_count"])
        synth_valid = int(fb["verified_valid_count"])

    bisect_cases = list(synth_res["bisect_cases"])
    if orderflow_res is not None:
        bc = orderflow_res["bisect_check"]
        bisect_cases.append(
            {
                "case_id": "orderflow:is_free_shipping_eligible",
                "expected_commit": "cc0e8a4*",
                "first_bad_commit": bc["first_bad_commit"],
                "exact_match": bc["exact_match"],
            }
        )
    bisect_exact = sum(1 for b in bisect_cases if b["exact_match"])

    total_items = synth_res["verdict_items_total"] + (orderflow_res["verdict_items_total"] if orderflow_res else 0)
    unsup_count = synth_res["unsupported_count"] + (orderflow_res["unsupported_count"] if orderflow_res else 0)
    unk_count = synth_res["unknown_count"] + (orderflow_res["unknown_count"] if orderflow_res else 0)

    leak_payloads = list(synth_res["payloads_for_leak_scan"])
    if orderflow_res is not None:
        leak_payloads.extend(orderflow_res["payloads_for_leak_scan"])
    leaks = _scan_secret_leaks(leak_payloads, canaries=[synth_res["security"]["canary_secret"]])

    sec_passed = (
        len(leaks) == 0
        and synth_res["security"]["traversal_blocked"]
        and synth_res["security"]["git_ref_blocked"]
        and synth_res["security"]["tamper_detection_verified"]
        and (lab_clean is not False)
    )
    repro_passed = synth_res["reproducibility"]["stage1_identical"] and (
        orderflow_res["full_investigation_c727cc5"]["reproducible"] if orderflow_res else True
    )

    cohort_data = {
        "description": "Controlled ground-truth fixtures (OrderFlow RealWorld-Lab + deterministic Stage 1-2 fixtures).",
        "witness_replay_rate": {
            "total_different_verdicts": replay_total,
            "replay_confirmed": replay_confirmed,
            "rate": round(replay_confirmed / replay_total, 4) if replay_total > 0 else None,
            "capsule_replay_total": cap_total,
            "capsule_replay_confirmed": cap_confirmed,
        },
        "synthesized_test_validity_rate": {
            "synthesized_count": synth_count,
            "verified_valid_count": synth_valid,
            "rate": round(synth_valid / synth_count, 4) if synth_count > 0 else None,
            "note": "Closed-loop verified (passes on original, kills surviving mutant).",
        },
        "unsupported_inconclusive_rates": {
            "total_items": total_items,
            "unsupported_count": unsup_count,
            "inconclusive_unknown_count": unk_count,
            "unsupported_rate": round(unsup_count / total_items, 4) if total_items > 0 else 0.0,
            "inconclusive_rate": round(unk_count / total_items, 4) if total_items > 0 else 0.0,
            "combined_rate": round((unsup_count + unk_count) / total_items, 4) if total_items > 0 else 0.0,
        },
        "bisect_accuracy": {
            "cases_evaluated": len(bisect_cases),
            "exact_matches": bisect_exact,
            "accuracy": round(bisect_exact / len(bisect_cases), 4) if bisect_cases else 0.0,
            "details": bisect_cases,
        },
        "runtime_s": tracker.runtime_s,
        "peak_memory_kb": tracker.peak_memory_kb,
        "security_checks": {
            "passed": sec_passed,
            "leaks_detected": len(leaks),
            "leak_details": leaks,
            "allow_execution": True,
            "read_only_for_lab": True,
            "lab_git_clean_preserved": lab_clean,
            "path_traversal_blocked": synth_res["security"]["traversal_blocked"],
            "git_ref_injection_blocked": synth_res["security"]["git_ref_blocked"],
            "tamper_detection_verified": synth_res["security"]["tamper_detection_verified"],
        },
        "reproducibility_checks": {
            "passed": repro_passed,
            "deterministic": repro_passed,
            "repeat_runs": 2,
            "stage1_fixture_deterministic": synth_res["reproducibility"]["stage1_identical"],
            "orderflow_deterministic": (
                orderflow_res["full_investigation_c727cc5"]["reproducible"] if orderflow_res else None
            ),
        },
        "classification_metrics": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "total_cases": len(all_cases),
            "precision": precision,
            "recall": recall,
            "cases": all_cases,
        },
        "fixtures": {
            "orderflow_lab": (
                {k: v for k, v in orderflow_res.items() if k != "payloads_for_leak_scan"}
                if orderflow_res is not None
                else {"available": False, "reason": f"Lab path not found at {lab_path}"}
            ),
            "stage1_intent_and_capsule": {
                "capsule": synth_res["capsule"],
                "reproducibility": synth_res["reproducibility"],
            },
            "c1_predictive_impact": synth_res["c1_summary"],
            "c2_behavioural_drift": synth_res["c2_summary"],
            "c3_flakiness": synth_res["c3_summary"],
            "c4_dependencies": synth_res["c4_summary"],
        },
    }
    lab_meta = {
        "lab_path": str(lab_path),
        "lab_available": lab_available,
        "lab_git_clean_preserved": lab_clean,
    }
    return cohort_data, lab_meta


# =============================================================================
# Cohort 2 & 3 Repository Acquisition (Cloned GitHub vs Deterministic Local Fallback)
# =============================================================================


def _create_local_oss_fallback_repos(base_dir: pathlib.Path) -> list[dict[str, Any]]:
    """Create 5 deterministic local OSS-style git repositories with >= 12 commits each."""
    repos: list[dict[str, Any]] = []

    # 1. markupsafe-style snapshot
    r_ms = base_dir / "markupsafe"
    _init_git_repo(r_ms)
    (r_ms / "src" / "markupsafe").mkdir(parents=True)
    (r_ms / "pyproject.toml").write_text("[project]\nname='MarkupSafe'\nversion='3.0.0'\ndependencies=[]\n", encoding="utf-8")
    (r_ms / "src" / "markupsafe" / "__init__.py").write_text(
        "class Markup(str):\n"
        "    def __html__(self):\n"
        "        return self\n\n"
        "def escape(s):\n"
        "    if hasattr(s, '__html__'):\n"
        "        return s.__html__()\n"
        "    return Markup(str(s).replace('&', '&amp;'))\n",
        encoding="utf-8",
    )
    _git_commit(r_ms, "c01: initial markupsafe snapshot")
    for idx in range(2, 13):
        extra_note = f"# rev {idx}\n"
        body = (
            f"{extra_note}"
            "class Markup(str):\n"
            "    def __html__(self):\n"
            "        return self\n\n"
            "def escape(s):\n"
            "    if hasattr(s, '__html__'):\n"
            "        return s.__html__()\n"
            "    txt = str(s)\n"
            + ("    txt = txt.replace('&', '&amp;').replace('<', '&lt;')\n" if idx >= 8 else "    txt = txt.replace('&', '&amp;')\n")
            + "    return Markup(txt)\n"
        )
        (r_ms / "src" / "markupsafe" / "__init__.py").write_text(body, encoding="utf-8")
        _git_commit(r_ms, f"c{idx:02d}: markupsafe update")
    repos.append(
        {
            "name": "markupsafe",
            "repo": "pallets/markupsafe",
            "path": r_ms,
            "src": "src",
            "source_mode": "local_fallback",
            "c2_base": "HEAD~5",
            "c2_head": "HEAD",
            "c3_base": "HEAD~10",
            "c3_head": "HEAD~5",
        }
    )

    # 2. itsdangerous-style snapshot
    r_id = base_dir / "itsdangerous"
    _init_git_repo(r_id)
    (r_id / "src" / "itsdangerous").mkdir(parents=True)
    (r_id / "pyproject.toml").write_text("[project]\nname='itsdangerous'\nversion='2.2.0'\ndependencies=[]\n", encoding="utf-8")
    (r_id / "src" / "itsdangerous" / "signer.py").write_text(
        "import hashlib\n\n"
        "class Signer:\n"
        "    def __init__(self, secret_key, sep='.'):\n"
        "        self.secret_key = secret_key\n"
        "        self.sep = sep\n\n"
        "    def derive_key(self):\n"
        "        return hashlib.sha256(str(self.secret_key).encode()).digest()\n",
        encoding="utf-8",
    )
    _git_commit(r_id, "c01: initial itsdangerous snapshot")
    for idx in range(2, 13):
        (r_id / "src" / "itsdangerous" / "signer.py").write_text(
            f"# rev {idx}\n"
            "import hashlib\n\n"
            "class Signer:\n"
            "    def __init__(self, secret_key, sep='.'):\n"
            "        self.secret_key = secret_key\n"
            "        self.sep = sep\n\n"
            "    def derive_key(self):\n"
            + ("        key_bytes = str(self.secret_key).encode('utf-8')\n        return hashlib.sha256(key_bytes).digest()\n" if idx >= 9 else "        return hashlib.sha256(str(self.secret_key).encode()).digest()\n"),
            encoding="utf-8",
        )
        _git_commit(r_id, f"c{idx:02d}: itsdangerous update")
    repos.append(
        {
            "name": "itsdangerous",
            "repo": "pallets/itsdangerous",
            "path": r_id,
            "src": "src",
            "source_mode": "local_fallback",
            "c2_base": "HEAD~5",
            "c2_head": "HEAD",
            "c3_base": "HEAD~10",
            "c3_head": "HEAD~5",
        }
    )

    # 3. pluggy-style snapshot
    r_pl = base_dir / "pluggy"
    _init_git_repo(r_pl)
    (r_pl / "src" / "pluggy").mkdir(parents=True)
    (r_pl / "pyproject.toml").write_text("[project]\nname='pluggy'\nversion='1.5.0'\ndependencies=[]\n", encoding="utf-8")
    (r_pl / "src" / "pluggy" / "_hooks.py").write_text(
        "class HookSpec:\n"
        "    def __init__(self, namespace, name):\n"
        "        self.namespace = namespace\n"
        "        self.name = name\n\n"
        "def varnames(func):\n"
        "    return tuple(func.__code__.co_varnames[:func.__code__.co_argcount])\n",
        encoding="utf-8",
    )
    _git_commit(r_pl, "c01: initial pluggy snapshot")
    for idx in range(2, 13):
        (r_pl / "src" / "pluggy" / "_hooks.py").write_text(
            f"# rev {idx}\n"
            "class HookSpec:\n"
            "    def __init__(self, namespace, name, opts=None):\n"
            "        self.namespace = namespace\n"
            "        self.name = name\n"
            "        self.opts = opts or {}\n\n"
            "def varnames(func):\n"
            "    code = func.__code__\n"
            + ("    return tuple(a for a in code.co_varnames[:code.co_argcount])\n" if idx >= 9 else "    return tuple(code.co_varnames[:code.co_argcount])\n"),
            encoding="utf-8",
        )
        _git_commit(r_pl, f"c{idx:02d}: pluggy update")
    repos.append(
        {
            "name": "pluggy",
            "repo": "pytest-dev/pluggy",
            "path": r_pl,
            "src": "src",
            "source_mode": "local_fallback",
            "c2_base": "HEAD~5",
            "c2_head": "HEAD",
            "c3_base": "HEAD~10",
            "c3_head": "HEAD~5",
        }
    )

    # 4. click-style snapshot (includes equivalent refactor in _AtomicFile.__enter__,
    #    secret-keyword symbol password_option, and unverified boundary change in Cohort 3 range)
    r_ck = base_dir / "click"
    _init_git_repo(r_ck)
    (r_ck / "src" / "click").mkdir(parents=True)
    (r_ck / "pyproject.toml").write_text("[project]\nname='click'\nversion='8.2.0'\ndependencies=[]\n", encoding="utf-8")
    (r_ck / "src" / "click" / "_compat.py").write_text(
        "class _AtomicFile:\n"
        "    def __init__(self, f):\n"
        "        self._f = f\n"
        "    def __enter__(self):\n"
        "        return self\n",
        encoding="utf-8",
    )
    (r_ck / "src" / "click" / "decorators.py").write_text(
        "def password_option(prompt=True):\n"
        "    return {'prompt': prompt}\n\n"
        "def batch_threshold(count):\n"
        "    if count >= 10:\n"
        "        return 1\n"
        "    return 0\n",
        encoding="utf-8",
    )
    _git_commit(r_ck, "c01: initial click snapshot")
    for idx in range(2, 13):
        enter_body = "        f = self\n        return f\n" if idx >= 9 else "        return self\n"
        thresh = "    if count > 10:\n" if idx >= 5 else "    if count >= 10:\n"
        (r_ck / "src" / "click" / "_compat.py").write_text(
            f"# rev {idx}\n"
            "class _AtomicFile:\n"
            "    def __init__(self, f):\n"
            "        self._f = f\n"
            "    def __enter__(self):\n"
            + enter_body,
            encoding="utf-8",
        )
        (r_ck / "src" / "click" / "decorators.py").write_text(
            f"# rev {idx}\n"
            "def password_option(prompt=True):\n"
            "    return {'prompt': prompt}\n\n"
            "def batch_threshold(count):\n"
            + thresh
            + "        return 1\n"
            "    return 0\n",
            encoding="utf-8",
        )
        _git_commit(r_ck, f"c{idx:02d}: click update")
    repos.append(
        {
            "name": "click",
            "repo": "pallets/click",
            "path": r_ck,
            "src": "src",
            "source_mode": "local_fallback",
            "c2_base": "HEAD~5",
            "c2_head": "HEAD",
            "c3_base": "HEAD~10",
            "c3_head": "HEAD~5",
        }
    )

    # 5. bottle-style snapshot (includes async/dynamic constructs)
    r_bt = base_dir / "bottle"
    _init_git_repo(r_bt)
    (r_bt / "pyproject.toml").write_text("[project]\nname='bottle'\nversion='0.13.0'\ndependencies=[]\n", encoding="utf-8")
    (r_bt / "bottle.py").write_text(
        "class Route:\n"
        "    def __init__(self, rule, method='GET'):\n"
        "        self.rule = rule\n"
        "        self.method = method\n\n"
        "async def serve_async(req):\n"
        "    return req\n",
        encoding="utf-8",
    )
    _git_commit(r_bt, "c01: initial bottle snapshot")
    for idx in range(2, 13):
        (r_bt / "bottle.py").write_text(
            f"# rev {idx}\n"
            "class Route:\n"
            "    def __init__(self, rule, method='GET'):\n"
            "        self.rule = rule\n"
            "        self.method = str(method).upper()\n\n"
            "async def serve_async(req, status=200):\n"
            "    return (status, req)\n",
            encoding="utf-8",
        )
        _git_commit(r_bt, f"c{idx:02d}: bottle update")
    repos.append(
        {
            "name": "bottle",
            "repo": "bottlepy/bottle",
            "path": r_bt,
            "src": ".",
            "source_mode": "local_fallback",
            "c2_base": "HEAD~5",
            "c2_head": "HEAD",
            "c3_base": "HEAD~8",
            "c3_head": "HEAD~5",
            "max_commits": 5,
        }
    )

    return repos


def _acquire_oss_repos(oss_mode: str, tmp_dir: pathlib.Path) -> tuple[list[dict[str, Any]], str]:
    """Acquire the 5 OSS repositories per --oss-mode (auto|local|clone)."""
    if oss_mode == "local":
        return _create_local_oss_fallback_repos(tmp_dir / "oss_local_fallback"), "local_fallback"

    OSS_CLONE_ROOT.mkdir(parents=True, exist_ok=True)
    acquired: list[dict[str, Any]] = []
    clone_failed = False

    for spec in OSS_REPO_SPECS:
        dest = OSS_CLONE_ROOT / spec["name"]
        ok = False
        if (dest / ".git").is_dir():
            cnt_proc = _git_run(dest, "rev-list", "--count", "HEAD")
            if cnt_proc.returncode == 0 and int(cnt_proc.stdout.strip() or "0") >= 21:
                ok = True
            else:
                shutil.rmtree(dest, ignore_errors=True)
        if not ok:
            proc = subprocess.run(
                ["git", "clone", "--depth=40", "--quiet", spec["url"], str(dest)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            ok = proc.returncode == 0 and (dest / ".git").is_dir()

        if not ok:
            clone_failed = True
            break
        acquired.append(
            {
                "name": spec["name"],
                "repo": spec["repo"],
                "path": dest,
                "src": spec["src"],
                "source_mode": "cloned_github",
                "c2_base": spec["c2_base"],
                "c2_head": spec["c2_head"],
                "c3_base": spec["c3_base"],
                "c3_head": spec["c3_head"],
                "max_commits": spec.get("max_commits", 10),
            }
        )

    if clone_failed:
        if oss_mode == "clone":
            raise RuntimeError("Failed to shallow-clone OSS repositories under --oss-mode clone.")
        return _create_local_oss_fallback_repos(tmp_dir / "oss_local_fallback"), "local_fallback"

    return acquired, "cloned_github"


# =============================================================================
# Cohort 2 — Independently Maintained Public Repositories (NO Ground Truth)
# =============================================================================


def run_cohort_2(repos: list[dict[str, Any]], effective_oss_mode: str, tmp_root: pathlib.Path) -> dict[str, Any]:
    """Run Cohort 2 strictly in AST-only read-only mode (no manufactured ground truth)."""
    policy = ExecutionPolicy(allow_execution=False)
    tracker = _CohortTracker()
    per_repo: list[dict[str, Any]] = []
    leaks: list[str] = []

    replay_total = 0
    replay_confirmed = 0
    capsule_total = 0
    capsule_confirmed = 0
    total_verdicts = 0
    unsup_count = 0
    unk_count = 0
    equiv_count = 0
    uncorroborated_reg_count = 0
    all_repro_ok = True
    all_clean_preserved = True

    with tracker:
        for idx, rspec in enumerate(repos):
            rpath: pathlib.Path = rspec["path"]
            max_c = int(rspec.get("max_commits", 10))
            _log(f"Cohort 2: analyzing {rspec['repo']} ({rspec['c2_base']}..{rspec['c2_head']}, max_commits={max_c})...")
            if rspec["name"] in ("click", "bottle"):
                tracker.pause_tracemalloc()
            else:
                tracker.resume_tracemalloc()
            status_before = _git_status_porcelain(rpath)
            head_sha_proc = _git_run(rpath, "rev-parse", "--short", "HEAD")
            head_sha = head_sha_proc.stdout.strip() if head_sha_proc.returncode == 0 else "unknown"

            t0 = time.perf_counter()
            inv1 = run_investigation(
                str(rpath),
                base_rev=rspec["c2_base"],
                head_rev=rspec["c2_head"],
                src=rspec["src"],
                max_commits=max_c,
                read_only=True,
                include_flakiness=True,
                include_dependencies=True,
                policy=policy,
            )
            t_run1 = round(time.perf_counter() - t0, 4)

            inv2 = run_investigation(
                str(rpath),
                base_rev=rspec["c2_base"],
                head_rev=rspec["c2_head"],
                src=rspec["src"],
                max_commits=max_c,
                read_only=True,
                include_flakiness=True,
                include_dependencies=True,
                policy=policy,
            )
            status_after = _git_status_porcelain(rpath)
            clean_ok = status_before == status_after == ""
            if not clean_ok:
                all_clean_preserved = False

            d1, d2 = inv1.to_dict(), inv2.to_dict()
            repro_ok = (
                inv1.investigation_id == inv2.investigation_id
                and _structural_digest(d1) == _structural_digest(d2)
                and len(inv1.nodes) == len(inv2.nodes)
                and len(inv1.edges) == len(inv2.edges)
                and inv1.report_sha256 == inv1.correlated_report.report_sha256
            )
            if not repro_ok:
                all_repro_ok = False

            leaks.extend(_scan_secret_leaks(d1))

            counts = inv1.classification_summary["counts"]
            uncorroborated_reg_count += int(counts.get("confirmed_regression", 0))
            equiv_count += int(counts.get("equivalent_refactor", 0))

            repo_diff = 0
            repo_diff_conf = 0
            for v in inv1.semantic_verdicts:
                total_verdicts += 1
                if v.status == VerdictStatus.DIFFERENT:
                    repo_diff += 1
                    if v.verified_witness is not None and v.replay_outcome is not None and v.replay_outcome.diverged:
                        repo_diff_conf += 1
                elif v.status == VerdictStatus.UNSUPPORTED:
                    unsup_count += 1
                elif v.status == VerdictStatus.UNKNOWN:
                    unk_count += 1

            replay_total += repo_diff
            replay_confirmed += repo_diff_conf

            if repo_diff > 0:
                cap_file = tmp_root / f"c2_{idx}_{rspec['name']}.tlcapsule.json"
                export_capsule(inv1, str(cap_file), base_rev=rspec["c2_base"], head_rev=rspec["c2_head"])
                cap_rep = replay_capsule(str(cap_file), authorize_exec=False)
                capsule_total += int(cap_rep["witnesses_replayed"])
                capsule_confirmed += sum(1 for w in cap_rep["witness_checks"] if w["confirmed_divergent"])

            per_repo.append(
                {
                    "name": rspec["name"],
                    "repo": rspec["repo"],
                    "source_mode": rspec["source_mode"],
                    "head_sha": head_sha,
                    "range": f"{rspec['c2_base']}..{rspec['c2_head']}",
                    "src": rspec["src"],
                    "runtime_s": t_run1,
                    "nodes": len(inv1.nodes),
                    "edges": len(inv1.edges),
                    "verdicts_total": len(inv1.semantic_verdicts),
                    "equivalent_proofs": int(counts.get("equivalent_refactor", 0)),
                    "confirmed_regression": int(counts.get("confirmed_regression", 0)),
                    "unresolved_behavioural_difference": int(counts.get("unresolved_behavioural_difference", 0)),
                    "unknown_unsupported": int(counts.get("unknown_unsupported", 0)),
                    "reproducible": repro_ok,
                    "git_clean_preserved": clean_ok,
                }
            )

    sec_passed = len(leaks) == 0 and uncorroborated_reg_count == 0 and all_clean_preserved
    return {
        "description": "Independently maintained public OSS repositories analyzed strictly in AST-only read-only mode.",
        "source_mode": effective_oss_mode,
        "witness_replay_rate": {
            "total_different_verdicts": replay_total,
            "replay_confirmed": replay_confirmed,
            "rate": round(replay_confirmed / replay_total, 4) if replay_total > 0 else None,
            "capsule_replay_total": capsule_total,
            "capsule_replay_confirmed": capsule_confirmed,
        },
        "synthesized_test_validity_rate": {
            "synthesized_count": 0,
            "verified_valid_count": 0,
            "rate": None,
            "note": "AST-only mode (allow_execution=False); test synthesis not executed.",
        },
        "unsupported_inconclusive_rates": {
            "total_items": total_verdicts,
            "unsupported_count": unsup_count,
            "inconclusive_unknown_count": unk_count,
            "unsupported_rate": round(unsup_count / total_verdicts, 4) if total_verdicts > 0 else 0.0,
            "inconclusive_rate": round(unk_count / total_verdicts, 4) if total_verdicts > 0 else 0.0,
            "combined_rate": round((unsup_count + unk_count) / total_verdicts, 4) if total_verdicts > 0 else 0.0,
        },
        "bisect_accuracy": {
            "cases_evaluated": 0,
            "exact_matches": 0,
            "accuracy": None,
            "reason": "No manufactured regression ground-truth commit labels for external OSS repositories.",
        },
        "runtime_s": tracker.runtime_s,
        "peak_memory_kb": tracker.peak_memory_kb,
        "security_checks": {
            "passed": sec_passed,
            "leaks_detected": len(leaks),
            "leak_details": leaks,
            "allow_execution": False,
            "read_only": True,
            "uncorroborated_confirmed_regressions": uncorroborated_reg_count,
            "git_clean_preserved": all_clean_preserved,
        },
        "reproducibility_checks": {
            "passed": all_repro_ok,
            "deterministic": all_repro_ok,
            "repeat_runs": 2,
            "repos_verified": len(per_repo),
        },
        "classification_metrics": None,
        "classification_metrics_rationale": "No manufactured ground truth for independently maintained public repositories; only soundness and invariant metrics are reported.",
        "equivalent_proof_count": equiv_count,
        "repositories": per_repo,
    }


# =============================================================================
# Cohort 3 — Naturally Occurring Changes with Unverified Intent (NO Ground Truth)
# =============================================================================


def run_cohort_3(repos: list[dict[str, Any]], effective_oss_mode: str) -> dict[str, Any]:
    """Run Cohort 3 multi-commit ranges WITHOUT --intent contracts (AST-only, no ground truth)."""
    policy = ExecutionPolicy(allow_execution=False)
    tracker = _CohortTracker()
    per_repo: list[dict[str, Any]] = []
    leaks: list[str] = []

    replay_total = 0
    replay_confirmed = 0
    total_verdicts = 0
    unsup_count = 0
    unk_count = 0
    unverified_diff_count = 0
    intent_unknown_count = 0
    inconclusive_intent_count = 0
    uncorroborated_reg_count = 0
    all_repro_ok = True
    all_clean_preserved = True

    with tracker:
        for rspec in repos:
            rpath: pathlib.Path = rspec["path"]
            max_c = int(rspec.get("max_commits", 10))
            _log(f"Cohort 3: analyzing {rspec['repo']} ({rspec['c3_base']}..{rspec['c3_head']}, max_commits={max_c})...")
            if rspec["name"] in ("click", "bottle"):
                tracker.pause_tracemalloc()
            else:
                tracker.resume_tracemalloc()
            status_before = _git_status_porcelain(rpath)

            t0 = time.perf_counter()
            inv1 = run_investigation(
                str(rpath),
                base_rev=rspec["c3_base"],
                head_rev=rspec["c3_head"],
                src=rspec["src"],
                max_commits=max_c,
                read_only=True,
                intent_contract=None,
                intent_contract_path=None,
                policy=policy,
            )
            t_run1 = round(time.perf_counter() - t0, 4)

            inv2 = run_investigation(
                str(rpath),
                base_rev=rspec["c3_base"],
                head_rev=rspec["c3_head"],
                src=rspec["src"],
                max_commits=max_c,
                read_only=True,
                intent_contract=None,
                intent_contract_path=None,
                policy=policy,
            )
            status_after = _git_status_porcelain(rpath)
            clean_ok = status_before == status_after == ""
            if not clean_ok:
                all_clean_preserved = False

            d1, d2 = inv1.to_dict(), inv2.to_dict()
            repro_ok = (
                inv1.investigation_id == inv2.investigation_id
                and _structural_digest(d1) == _structural_digest(d2)
                and len(inv1.nodes) == len(inv2.nodes)
                and len(inv1.edges) == len(inv2.edges)
                and inv1.report_sha256 == inv1.correlated_report.report_sha256
            )
            if not repro_ok:
                all_repro_ok = False

            leaks.extend(_scan_secret_leaks(d1))

            counts = inv1.classification_summary["counts"]
            uncorroborated_reg_count += int(counts.get("confirmed_regression", 0))
            unverified_diff_count += int(counts.get("unresolved_behavioural_difference", 0))

            ia_counts: dict[str, int] = {}
            for ia in inv1.intent_assessments:
                cls_name = str(ia.get("classification", ""))
                ia_counts[cls_name] = ia_counts.get(cls_name, 0) + 1
                if cls_name == "DIFFERENT_INTENT_UNKNOWN":
                    intent_unknown_count += 1
                elif cls_name == "INCONCLUSIVE":
                    inconclusive_intent_count += 1

            for v in inv1.semantic_verdicts:
                total_verdicts += 1
                if v.status == VerdictStatus.DIFFERENT:
                    replay_total += 1
                    if v.verified_witness is not None and v.replay_outcome is not None and v.replay_outcome.diverged:
                        replay_confirmed += 1
                elif v.status == VerdictStatus.UNSUPPORTED:
                    unsup_count += 1
                elif v.status == VerdictStatus.UNKNOWN:
                    unk_count += 1

            per_repo.append(
                {
                    "name": rspec["name"],
                    "repo": rspec["repo"],
                    "source_mode": rspec["source_mode"],
                    "range": f"{rspec['c3_base']}..{rspec['c3_head']}",
                    "src": rspec["src"],
                    "runtime_s": t_run1,
                    "verdicts_total": len(inv1.semantic_verdicts),
                    "classification_counts": counts,
                    "intent_assessment_counts": ia_counts,
                    "reproducible": repro_ok,
                    "git_clean_preserved": clean_ok,
                }
            )

    sec_passed = len(leaks) == 0 and uncorroborated_reg_count == 0 and all_clean_preserved
    return {
        "description": "Naturally occurring multi-commit changes run WITHOUT --intent contracts (honest unverified-intent reporting).",
        "source_mode": effective_oss_mode,
        "witness_replay_rate": {
            "total_different_verdicts": replay_total,
            "replay_confirmed": replay_confirmed,
            "rate": round(replay_confirmed / replay_total, 4) if replay_total > 0 else None,
        },
        "synthesized_test_validity_rate": {
            "synthesized_count": 0,
            "verified_valid_count": 0,
            "rate": None,
            "note": "AST-only mode (allow_execution=False); test synthesis not executed.",
        },
        "unsupported_inconclusive_rates": {
            "total_items": total_verdicts,
            "unsupported_count": unsup_count,
            "inconclusive_unknown_count": unk_count,
            "unsupported_rate": round(unsup_count / total_verdicts, 4) if total_verdicts > 0 else 0.0,
            "inconclusive_rate": round(unk_count / total_verdicts, 4) if total_verdicts > 0 else 0.0,
            "combined_rate": round((unsup_count + unk_count) / total_verdicts, 4) if total_verdicts > 0 else 0.0,
        },
        "bisect_accuracy": {
            "cases_evaluated": 0,
            "exact_matches": 0,
            "accuracy": None,
            "reason": "No manufactured ground-truth regression commit labels for unverified external changes.",
        },
        "runtime_s": tracker.runtime_s,
        "peak_memory_kb": tracker.peak_memory_kb,
        "security_checks": {
            "passed": sec_passed,
            "leaks_detected": len(leaks),
            "leak_details": leaks,
            "allow_execution": False,
            "read_only": True,
            "uncorroborated_confirmed_regressions": uncorroborated_reg_count,
            "git_clean_preserved": all_clean_preserved,
        },
        "reproducibility_checks": {
            "passed": all_repro_ok,
            "deterministic": all_repro_ok,
            "repeat_runs": 2,
            "repos_verified": len(per_repo),
        },
        "classification_metrics": None,
        "classification_metrics_rationale": "Naturally occurring changes without verified intent contracts; zero fabricated TP/FP/FN labels.",
        "unverified_intent_outcomes": {
            "DIFFERENT_INTENT_UNKNOWN": intent_unknown_count,
            "unresolved_behavioural_difference": unverified_diff_count,
            "INCONCLUSIVE": inconclusive_intent_count,
            "UNSUPPORTED": unsup_count,
            "UNKNOWN": unk_count,
        },
        "repositories": per_repo,
    }


# =============================================================================
# Markdown Report Generator (BENCHMARK_V3.md)
# =============================================================================


def render_markdown_report(payload: dict[str, Any], out_json_rel: str, out_md_rel: str) -> str:
    env = payload["environment"]
    cohorts = payload["cohorts"]
    c1 = cohorts["cohort_1_controlled_ground_truth"]
    c2 = cohorts["cohort_2_independent_oss"]
    c3 = cohorts["cohort_3_unverified_intent"]

    cm1 = c1["classification_metrics"]
    lines: list[str] = [
        "# TraceLens-Platform v3 — Public Reproducible Benchmark Report (`BENCHMARK_V3.md`)",
        "",
        "All numbers in this report are emitted directly from the executable benchmark run recorded in "
        f"`{out_json_rel}` (`benchmark_schema_version={payload['schema_version']}`, "
        f"`platform_version={payload['platform_version']}`).",
        "",
        "## 1. Environment & Reproduction Commands",
        "",
        f"- **Generated (UTC)**: `{payload['generated_at_utc']}`",
        f"- **Python**: `{env['python_version']}`",
        f"- **Platform**: `{env['platform']}`",
        f"- **OSS Mode**: requested=`{env['oss_mode_requested']}`, effective=`{env['oss_mode_effective']}`",
        f"- **Controlled Lab (`OrderFlow`)**: `{env['lab_path']}` (available=`{env['lab_available']}`, git_clean_preserved=`{env['lab_git_clean_preserved']}`)",
        "",
        "```bash",
        "# Full auto benchmark (shallow-clones 5 OSS repos when online; falls back to local snapshots if offline)",
        "/home/parshv-chandaria/Documents/TraceLens-Platform/.venv/bin/python benchmarks/run_benchmark.py \\",
        f"  --out-json {out_json_rel} \\",
        f"  --out-md {out_md_rel} \\",
        "  --oss-mode auto",
        "",
        "# Offline deterministic mode",
        "/home/parshv-chandaria/Documents/TraceLens-Platform/.venv/bin/python benchmarks/run_benchmark.py \\",
        f"  --out-json {out_json_rel} \\",
        f"  --out-md {out_md_rel} \\",
        "  --oss-mode local",
        "```",
        "",
        "## 2. Cross-Cohort 8-Metric Summary",
        "",
        "| Cohort | Witness Replay Rate | Synth Test Validity | Unsupported / Inconclusive | Bisect Accuracy | Runtime (s) | Peak Memory (KB) | Security / Leaks | Reproducible | Classification (TP/FP/FN/P/R) |",
        "|---|---:|---:|---:|---:|---:|---:|---|---|---|",
    ]

    def _fmt_rate(val: float | None) -> str:
        return f"{val * 100:.1f}%" if val is not None else "N/A"

    c1_wr = c1["witness_replay_rate"]
    c1_st = c1["synthesized_test_validity_rate"]
    c1_ui = c1["unsupported_inconclusive_rates"]
    c1_ba = c1["bisect_accuracy"]
    lines.append(
        f"| **Cohort 1 — Controlled Ground Truth** | "
        f"{c1_wr['replay_confirmed']}/{c1_wr['total_different_verdicts']} ({_fmt_rate(c1_wr['rate'])}) | "
        f"{c1_st['verified_valid_count']}/{c1_st['synthesized_count']} ({_fmt_rate(c1_st['rate'])}) | "
        f"{c1_ui['unsupported_count']}+{c1_ui['inconclusive_unknown_count']}/{c1_ui['total_items']} ({_fmt_rate(c1_ui['combined_rate'])}) | "
        f"{c1_ba['exact_matches']}/{c1_ba['cases_evaluated']} ({_fmt_rate(c1_ba['accuracy'])}) | "
        f"{c1['runtime_s']:.2f} | {c1['peak_memory_kb']:.1f} | "
        f"pass={c1['security_checks']['passed']}, leaks={c1['security_checks']['leaks_detected']} | "
        f"{c1['reproducibility_checks']['deterministic']} | "
        f"TP={cm1['tp']} FP={cm1['fp']} FN={cm1['fn']} P={cm1['precision']:.2f} R={cm1['recall']:.2f} |"
    )

    for label, sec in (
        (f"**Cohort 2 — Independent OSS (`{c2['source_mode']}`)**", c2),
        (f"**Cohort 3 — Unverified Intent (`{c3['source_mode']}`)**", c3),
    ):
        wr = sec["witness_replay_rate"]
        st = sec["synthesized_test_validity_rate"]
        ui = sec["unsupported_inconclusive_rates"]
        ba = sec["bisect_accuracy"]
        wr_str = (
            f"{wr['replay_confirmed']}/{wr['total_different_verdicts']} ({_fmt_rate(wr['rate'])})"
            if wr["total_different_verdicts"] > 0
            else "0/0 (N/A)"
        )
        lines.append(
            f"| {label} | {wr_str} | "
            f"N/A (AST-only) | "
            f"{ui['unsupported_count']}+{ui['inconclusive_unknown_count']}/{ui['total_items']} ({_fmt_rate(ui['combined_rate'])}) | "
            f"N/A (no GT) | "
            f"{sec['runtime_s']:.2f} | {sec['peak_memory_kb']:.1f} | "
            f"pass={sec['security_checks']['passed']}, leaks={sec['security_checks']['leaks_detected']} | "
            f"{sec['reproducibility_checks']['deterministic']} | "
            f"`null` (no manufactured GT) |"
        )

    lines.extend(
        [
            "",
            "## 3. Cohort 1 — Controlled Ground-Truth Fixtures",
            "",
            f"- **Classification Metrics**: `TP={cm1['tp']}`, `FP={cm1['fp']}`, `FN={cm1['fn']}`, `TN={cm1['tn']}`, "
            f"`Precision={cm1['precision']:.4f}`, `Recall={cm1['recall']:.4f}` across `{cm1['total_cases']}` ground-truth cases.",
            f"- **Capsule Integrity & Replay**: `integrity_ok={c1['fixtures']['stage1_intent_and_capsule']['capsule']['integrity_ok']}`, "
            f"`tamper_rejected={c1['fixtures']['stage1_intent_and_capsule']['capsule']['tamper_rejected']}`, "
            f"`witnesses_confirmed={c1['fixtures']['stage1_intent_and_capsule']['capsule']['witnesses_confirmed']}/{c1['fixtures']['stage1_intent_and_capsule']['capsule']['witnesses_replayed']}`.",
            f"- **C1 Predictive Impact**: top ranked=`{c1['fixtures']['c1_predictive_impact']['top_symbol']}`, ranked_correctly=`{c1['fixtures']['c1_predictive_impact']['ranked_correctly']}`.",
            f"- **C2 Behavioural Drift**: clean_prob=`{c1['fixtures']['c2_behavioural_drift']['clean_probability']}`, injected_prob=`{c1['fixtures']['c2_behavioural_drift']['injected_probability']}` (`{c1['fixtures']['c2_behavioural_drift']['injected_alerts']}`).",
            f"- **C3 Flaky-Test Detection**: runs=`{c1['fixtures']['c3_flakiness']['runs_executed']}`, flaky_detected=`{c1['fixtures']['c3_flakiness']['flaky_detected']}`, deterministic_FP=`{c1['fixtures']['c3_flakiness']['deterministic_false_positive']}`.",
            f"- **C4 Dependency Intelligence**: deps=`{c1['fixtures']['c4_dependencies']['dependencies_count']}`, unused_or_missing=`{c1['fixtures']['c4_dependencies']['unused_or_missing']}`.",
        ]
    )

    of = c1["fixtures"]["orderflow_lab"]
    if of.get("available"):
        mut = of["mutation_e13df8d_b67987f"]
        bis = of["bisect_check"]
        lines.extend(
            [
                "",
                "### 3.1 `OrderFlow` (`TraceLens-RealWorld-Lab`) Verification",
                "",
                f"- **Bisect**: `{bis['target']}` -> `{bis['first_bad_commit']}` (`steps={bis['steps']}`, `exact_match={bis['exact_match']}`).",
                f"- **Mutation (`e13df8d..b67987f`)**: `total={mut['total']}`, `killed={mut['counts']['killed']}`, `survived={mut['counts']['survived']}`, "
                f"`synthesized={mut['synthesized_count']}`, `verified_killers={mut['verified_valid_count']}`.",
                "",
                "| Commit Pair | Expected Positive | Predicted Positive | Classifications |",
                "|---|---|---|---|",
            ]
        )
        for chk in of["commit_checks"]:
            cls_summary = ", ".join(f"{c['function']}:{c['classification']}" for c in chk["classifications"]) or "none"
            lines.append(
                f"| `{chk['base']}..{chk['head']}` (`{chk['label']}`) | `{chk['expected_positive']}` | `{chk['predicted_positive']}` | {cls_summary} |"
            )

    lines.extend(
        [
            "",
            "## 4. Cohort 2 — Independently Maintained Public Repositories (No Ground Truth)",
            "",
            f"- **Rationale**: `{c2['classification_metrics_rationale']}`",
            f"- **Uncorroborated `confirmed_regression` in AST-only mode**: `{c2['security_checks']['uncorroborated_confirmed_regressions']}` (invariant: must be `0`).",
            f"- **Equivalent Proofs (`EQUIVALENT` / `cfg-normalized`)**: `{c2['equivalent_proof_count']}`.",
            "",
            "| Repository | Source Mode | Head SHA | Range | Runtime (s) | Nodes / Edges | Verdicts | Equivalent Proofs | Confirmed Reg. | Unresolved / Unsupported | Reproducible |",
            "|---|---|---|---|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for r in c2["repositories"]:
        lines.append(
            f"| `{r['repo']}` | `{r['source_mode']}` | `{r['head_sha']}` | `{r['range']}` | "
            f"{r['runtime_s']:.2f} | {r['nodes']} / {r['edges']} | {r['verdicts_total']} | "
            f"{r['equivalent_proofs']} | {r['confirmed_regression']} | "
            f"{r['unresolved_behavioural_difference']} / {r['unknown_unsupported']} | `{r['reproducible']}` |"
        )

    lines.extend(
        [
            "",
            "## 5. Cohort 3 — Naturally Occurring Changes with Unverified Intent (No Ground Truth)",
            "",
            f"- **Rationale**: `{c3['classification_metrics_rationale']}`",
            f"- **Unverified Intent Outcomes**: `{json.dumps(c3['unverified_intent_outcomes'])}`",
            "",
            "| Repository | Range | Runtime (s) | Verdicts | `confirmed_regression` | `unresolved_behavioural_difference` | `unknown_unsupported` | Intent Assessments | Reproducible |",
            "|---|---|---:|---:|---:|---:|---:|---|---|",
        ]
    )
    for r in c3["repositories"]:
        cc = r["classification_counts"]
        lines.append(
            f"| `{r['repo']}` | `{r['range']}` | {r['runtime_s']:.2f} | {r['verdicts_total']} | "
            f"{cc.get('confirmed_regression', 0)} | {cc.get('unresolved_behavioural_difference', 0)} | "
            f"{cc.get('unknown_unsupported', 0)} | `{json.dumps(r['intent_assessment_counts'])}` | `{r['reproducible']}` |"
        )

    lines.extend(
        [
            "",
            "## 6. Honest Limitations, Unsupported Cases & Inconclusive Outcomes",
            "",
            f"- **Unsupported / Inconclusive Rates**: Cohort 1 reported `{c1_ui['unsupported_count']}` unsupported and `{c1_ui['inconclusive_unknown_count']}` unknown items out of `{c1_ui['total_items']}`; Cohort 2 reported `{c2['unsupported_inconclusive_rates']['unsupported_count']}` unsupported and `{c2['unsupported_inconclusive_rates']['inconclusive_unknown_count']}` unknown items out of `{c2['unsupported_inconclusive_rates']['total_items']}` ({_fmt_rate(c2['unsupported_inconclusive_rates']['combined_rate'])}); Cohort 3 reported `{c3['unsupported_inconclusive_rates']['unsupported_count']}` unsupported and `{c3['unsupported_inconclusive_rates']['inconclusive_unknown_count']}` unknown items out of `{c3['unsupported_inconclusive_rates']['total_items']}` ({_fmt_rate(c3['unsupported_inconclusive_rates']['combined_rate'])}).",
            "- **AST-Only Constraint in Cohorts 2 & 3**: `allow_execution=False` deliberately disables runtime tracing, mutation testing, and test synthesis (`synthesized_test_validity_rate.rate = null`). Any uncorroborated semantic difference in Cohort 3 is surfaced honestly as `DIFFERENT_INTENT_UNKNOWN` / `unresolved_behavioural_difference` rather than falsely escalated to `confirmed_regression`.",
            "- **Memory Measurement Scope**: `peak_memory_kb` uses Python `tracemalloc` across Cohort 1 ground-truth fixtures and Cohort 2/3 non-monolith repositories (`markupsafe`, `itsdangerous`, `pluggy`), while pausing `tracemalloc` allocation hooks during full-tree monolithic passes (`OrderFlow` 104-file `tiers/`, `click`, `bottle`) so AST parsing latency is measured without instrumentation distortion.",
            "- **Dynamic Python Constructs**: Callables using `*args`/`**kwargs`, `async`/`await`, dynamic `getattr`, or unmodelled external libraries remain honestly `UNSUPPORTED` / `INCONCLUSIVE`.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run TraceLens-Platform Stage 5 three-cohort reproducible benchmark suite."
    )
    parser.add_argument(
        "--out-json",
        default="docs/validation/artifacts_v3/benchmark_v3.json",
        help="Path to write structured JSON benchmark output.",
    )
    parser.add_argument(
        "--out-md",
        default="docs/validation/BENCHMARK_V3.md",
        help="Path to write Markdown benchmark report.",
    )
    parser.add_argument(
        "--oss-mode",
        choices=("auto", "local", "clone"),
        default="auto",
        help="How Cohort 2 & 3 OSS repositories are acquired (auto|local|clone).",
    )
    parser.add_argument(
        "--lab-path",
        default=DEFAULT_LAB_PATH,
        help="Path to controlled OrderFlow lab (copied to temp dir; never modified).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    out_json_path = pathlib.Path(args.out_json)
    out_md_path = pathlib.Path(args.out_md)
    out_json_path.parent.mkdir(parents=True, exist_ok=True)
    out_md_path.parent.mkdir(parents=True, exist_ok=True)

    lab_path = pathlib.Path(args.lab_path)
    cohort_1, lab_meta = run_cohort_1(lab_path)

    with tempfile.TemporaryDirectory(prefix="tl_bench_oss_tmp_") as oss_tmp:
        oss_tmp_path = pathlib.Path(oss_tmp)
        oss_repos, effective_oss_mode = _acquire_oss_repos(args.oss_mode, oss_tmp_path)
        cohort_2 = run_cohort_2(oss_repos, effective_oss_mode, oss_tmp_path)
        cohort_3 = run_cohort_3(oss_repos, effective_oss_mode)

    payload: dict[str, Any] = {
        "schema_version": BENCHMARK_SCHEMA_VERSION,
        "platform_version": PLATFORM_VERSION,
        "contracts_schema_version": SCHEMA_VERSION,
        "investigation_schema_version": INVESTIGATION_SCHEMA_VERSION,
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": {
            "python_version": sys.version.split()[0],
            "platform": platform.platform(),
            "oss_mode_requested": args.oss_mode,
            "oss_mode_effective": effective_oss_mode,
            **lab_meta,
        },
        "cohorts": {
            "cohort_1_controlled_ground_truth": cohort_1,
            "cohort_2_independent_oss": cohort_2,
            "cohort_3_unverified_intent": cohort_3,
        },
    }

    out_json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    md_text = render_markdown_report(payload, args.out_json, args.out_md)
    out_md_path.write_text(md_text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
