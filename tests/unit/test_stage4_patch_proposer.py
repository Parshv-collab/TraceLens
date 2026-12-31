"""Acceptance tests for Stage 4 Batch 4D: multi-check patch proposal and isolated verification."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from tracelens.contracts import PropagationEpistemic
from tracelens.investigation.patch_proposer import propose_and_verify_patch
from tracelens.sandbox import OsSandbox


def _dir_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_valid_multiline_patch_verified_experimentally_observed(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = (
        "def tier_discount(amount: int, vip: bool) -> int:\n"
        "    if vip and amount >= 100:\n"
        "        return amount - 20\n"
        "    if amount >= 100:\n"
        "        return amount - 10\n"
        "    return amount\n"
    )
    new_src = (
        "def tier_discount(amount: int, vip: bool) -> int:\n"
        "    if vip and amount > 100:\n"
        "        return amount - 20\n"
        "    if amount > 100:\n"
        "        return amount - 10\n"
        "    return amount\n"
    )
    res = propose_and_verify_patch(
        old_src, new_src, file_path="billing.py", func_name="tier_discount",
        triggering_witnesses=[{"amount": 100, "vip": True}],
        unaffected_inputs=[{"amount": 50, "vip": False}, {"amount": 200, "vip": True}],
        additional_witnesses=[{"amount": 100, "vip": False}],
        allow_execution=True, sandbox=sb,
    )
    assert res.patch_generated is True
    assert res.patch_applied is True
    assert res.patch_executed is True
    assert res.behavioral_checks_passed is True
    assert res.patch_verified is True
    assert res.epistemic_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED
    assert "--- a/billing.py" in res.unified_diff


def test_over_narrow_patch_breaking_unaffected_or_additional_witness_rejected() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def calc(x: int) -> int:\n    return x * 2 if x >= 10 else x\n"
    new_src = "def calc(x: int) -> int:\n    return x * 2 if x > 10 else x\n"
    over_narrow = (
        "def calc(x: int) -> int:\n"
        "    if x == 10:\n"
        "        return 20\n"
        "    return 0\n"
    )
    res = propose_and_verify_patch(
        old_src, new_src, file_path="calc.py", func_name="calc",
        triggering_witnesses=[{"x": 10}],
        unaffected_inputs=[{"x": 20}],
        candidate_patched_source=over_narrow,
        strategy="over_narrow",
        allow_execution=True, sandbox=sb,
    )
    assert res.patch_generated is True
    assert res.patch_applied is True
    assert res.patch_executed is True
    assert res.behavioral_checks_passed is False
    assert res.patch_verified is False
    assert res.epistemic_status == PropagationEpistemic.UNKNOWN


def test_patch_failing_existing_repo_tests_rejected_and_repo_untouched(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    old_src = "def add(a: int, b: int) -> int:\n    return a + b\n"
    new_src = "def add(a: int, b: int) -> int:\n    return a - b\n"
    (repo / "math_ops.py").write_text(new_src, encoding="utf-8")
    (repo / "tests" / "test_math.py").write_text(
        "from math_ops import add\ndef test_contract():\n    assert add(1, 2) == 3\n    assert add(5, 5) == 999\n",
        encoding="utf-8",
    )
    before_hashes = _dir_hashes(repo)
    res = propose_and_verify_patch(
        old_src, new_src, file_path="math_ops.py", func_name="add",
        triggering_witnesses=[{"a": 1, "b": 2}],
        unaffected_inputs=[{"a": 0, "b": 0}],
        repo_root=str(repo), allow_execution=True, sandbox=sb,
    )
    after_hashes = _dir_hashes(repo)
    assert before_hashes == after_hashes
    assert res.patch_executed is True
    assert res.behavioral_checks_passed is True
    assert res.patch_verified is False
    assert res.epistemic_status == PropagationEpistemic.UNKNOWN
    repo_check = next(c for c in res.checks if c.name == "repo_tests")
    assert repo_check.applicable is True
    assert repo_check.executed is True
    assert repo_check.passed is False


def test_execution_disabled_prevents_patch_execution() -> None:
    res = propose_and_verify_patch(
        "def f(x): return x + 1", "def f(x): return x + 2",
        file_path="m.py", func_name="f", triggering_witnesses=[{"x": 1}],
        allow_execution=False,
    )
    assert res.patch_generated is True
    assert res.patch_applied is True
    assert res.patch_executed is False
    assert res.behavioral_checks_passed is False
    assert res.patch_verified is False
    assert res.epistemic_status == PropagationEpistemic.UNKNOWN


def test_empty_or_unexecuted_checks_fail_closed(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def f(x: int) -> int:\n    return x + 1\n"
    new_src = "def f(x: int) -> int:\n    return x + 2\n"

    # 1. No checks applicable at all -> patch_verified must be False (no all([]) vacuously True)
    res_empty = propose_and_verify_patch(
        old_src, new_src, file_path="m.py", func_name="f",
        triggering_witnesses=(), unaffected_inputs=(), additional_witnesses=(),
        repo_root=None, allow_execution=True, sandbox=sb,
    )
    assert res_empty.patch_executed is True
    assert res_empty.behavioral_checks_passed is False
    assert res_empty.patch_verified is False
    assert res_empty.epistemic_status == PropagationEpistemic.UNKNOWN

    # 2. Applicable check exists (repo_tests), but sandbox blocks execution -> patch_verified False
    repo = tmp_path / "repo_blocked"
    (repo / "tests").mkdir(parents=True)
    (repo / "m.py").write_text(new_src, encoding="utf-8")
    (repo / "tests" / "test_m.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    class _NoExecSandbox(OsSandbox):
        def is_available(self) -> bool:
            return False

    res_noexec = propose_and_verify_patch(
        old_src, new_src, file_path="m.py", func_name="f",
        triggering_witnesses=({"x": 1},), repo_root=str(repo),
        allow_execution=True, sandbox=_NoExecSandbox(),
    )
    assert res_noexec.patch_executed is False
    assert res_noexec.patch_verified is False
    assert res_noexec.epistemic_status == PropagationEpistemic.UNKNOWN
