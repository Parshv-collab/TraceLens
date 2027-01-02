"""Regression and performance tests for all findings in the Stage 6C audit."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from tracelens.contracts import VerdictStatus
from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
from tracelens.history_intel.fix_validator import HistoricalFixVerdict, validate_historical_fix
from tracelens.history_intel.intent_analyzer import analyze_historical_intent
from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy, RedactionPolicy
from tracelens.semantic.diff_runner import compare_callables_sandboxed


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, text=True, capture_output=True)


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@tracelens.local")
    _git(repo, "config", "user.name", "Test")
    return repo


def test_redaction_policy_is_sensitive_name_speed_and_accuracy() -> None:
    pol = RedactionPolicy()
    assert pol.is_sensitive_name("api_key") is True
    assert pol.is_sensitive_name("userToken") is True
    assert pol.is_sensitive_name("lineno") is False
    custom = RedactionPolicy(secret_name_words=("custom_pin",))
    assert custom.is_sensitive_name("my_custom_pin") is True
    assert custom.is_sensitive_name("api_key") is False

    t0 = time.perf_counter()
    for _ in range(25000):
        pol.is_sensitive_name("lineno")
        pol.is_sensitive_name("symbol")
    assert (time.perf_counter() - t0) < 0.5


def test_property_reproducer_verified_true_in_full_investigation(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "box.py").write_text(
        "class Box:\n    def __init__(self) -> None:\n        self._v = 1\n    @property\n    def val(self) -> int:\n        return self._v\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "box.py").write_text(
        "class Box:\n    def __init__(self) -> None:\n        self._v = 1\n    @property\n    def val(self) -> int:\n        return self._v + 1\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v2")

    inv = run_investigation(
        str(repo), base_rev="HEAD~1", head_rev="HEAD", policy=ExecutionPolicy(allow_execution=True)
    )
    reps = inv.to_dict()["reproducers"]
    assert reps
    ver = reps[0]["verification"]
    assert ver["executed"] is True
    assert ver["demonstrated_difference"] is True
    assert "obj.val()" not in reps[0]["repro_script"]
    assert "obj.val" in reps[0]["repro_script"]


def test_module_constant_commit_with_test_specs_validated_in_sandbox(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "rules.py").write_text("PATTERN = 'abc'\ndef check(s):\n    return s == PATTERN\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_rules.py").write_text(
        "from rules import check\ndef test_pattern():\n    assert check('abc')\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    (repo / "rules.py").write_text("PATTERN = 'xyz'\ndef check(s):\n    return s == PATTERN\n", encoding="utf-8")
    (repo / "tests" / "test_rules.py").write_text(
        "from rules import check\ndef test_pattern():\n    assert check('xyz')\n", encoding="utf-8"
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: require xyz pattern")

    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = disc.candidates[0]
    intent = analyze_historical_intent(disc, cand)
    blocked = validate_historical_fix(
        disc, cand, file_path="rules.py", func_name="<module>", allow_execution=False, intent_record=intent
    )
    assert blocked.classification == HistoricalFixVerdict.HISTORICAL_ANALYSIS_UNSUPPORTED

    inv = run_investigation(
        str(repo), base_rev="HEAD~1", head_rev="HEAD",
        policy=ExecutionPolicy(allow_execution=True), validate_history=True,
    )
    hvals = inv.to_dict()["historical_validations"]
    assert hvals and hvals[0]["classification"] == "VALIDATED_HISTORICAL_FIX"


def test_docstring_only_equivalence_respects_runtime_doc_refs() -> None:
    sb = OsSandbox()
    old_doc = 'class Marker:\n    """Old docs."""\n    def __init__(self, text: str) -> None:\n        self.text = text\n'
    new_doc = 'class Marker:\n    """New clearer docs."""\n    def __init__(self, text: str) -> None:\n        self.text = text\n'
    assert compare_callables_sandboxed(old_doc, new_doc, func_name="Marker", sandbox=sb).status == VerdictStatus.EQUIVALENT

    old_ref = 'def f(x: int) -> str:\n    """Old"""\n    return str(f.__doc__)\n'
    new_ref = 'def f(x: int) -> str:\n    """New"""\n    return str(f.__doc__)\n'
    assert compare_callables_sandboxed(old_ref, new_ref, func_name="f", sandbox=sb).status == VerdictStatus.DIFFERENT
