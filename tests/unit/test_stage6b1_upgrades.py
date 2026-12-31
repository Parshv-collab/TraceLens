"""Regression, security, and generalisation tests for Stage 6B.1 upgrades."""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

from tracelens.contracts import InputOrigin, VerdictStatus
from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
from tracelens.history_intel.fix_validator import HistoricalFixVerdict, validate_historical_fix
from tracelens.history_intel.intent_analyzer import analyze_historical_intent
from tracelens.history_intel.test_diff_validator import run_changed_tests_sandboxed
from tracelens.sandbox import OsSandbox
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.input_explorer import explore_callable_inputs


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, text=True, capture_output=True)


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@tracelens.local")
    _git(repo, "config", "user.name", "Test")
    return repo


def test_security_policy_blocks_changed_test_execution_when_disabled_or_no_sandbox(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def f(x):\n    setattr(f, '_v', x)\n    return x\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_f():\n    from app import f\n    assert f(1) == 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    (repo / "app.py").write_text("def f(x):\n    setattr(f, '_v', x)\n    return x + 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_f():\n    from app import f\n    assert f(1) == 2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: f returns x + 1")

    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = disc.candidates[0]
    intent = analyze_historical_intent(disc, cand)
    assert intent.test_specs

    res_no_exec = validate_historical_fix(
        disc, cand, file_path="app.py", func_name="f", allow_execution=False, intent_record=intent
    )
    assert res_no_exec.classification == HistoricalFixVerdict.HISTORICAL_ANALYSIS_UNSUPPORTED

    class DisabledSandbox(OsSandbox):
        def is_available(self) -> bool:
            return False

    res_no_sb = validate_historical_fix(
        disc, cand, file_path="app.py", func_name="f", allow_execution=True, sandbox=DisabledSandbox(), intent_record=intent
    )
    assert res_no_sb.classification == HistoricalFixVerdict.HISTORICAL_ANALYSIS_UNSUPPORTED
    assert run_changed_tests_sandboxed(
        disc, cand, "app.py", "f", intent_record=intent, sandbox=DisabledSandbox(), materialize_fn=lambda *a: None
    ) is None


def test_independent_old_vs_new_conftest_fixture_staging(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def val(x):\n    return x\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "conftest.py").write_text("import pytest\n@pytest.fixture\ndef base_val():\n    return 10\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text("def test_val(base_val):\n    from app import val\n    assert val(base_val) == 10\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    (repo / "app.py").write_text("def val(x):\n    return x + 1\n", encoding="utf-8")
    (repo / "tests" / "conftest.py").write_text("import pytest\n@pytest.fixture\ndef base_val():\n    return 10\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text("def test_val(base_val):\n    from app import val\n    assert val(base_val) == 11\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: val adds 1")

    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = disc.candidates[0]
    intent = analyze_historical_intent(disc, cand)
    res = validate_historical_fix(
        disc, cand, file_path="app.py", func_name="val", allow_execution=True, intent_record=intent
    )
    assert res.classification == HistoricalFixVerdict.VALIDATED_HISTORICAL_FIX


def test_unittest_camelcase_test_discovery(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    (repo / "test_app.py").write_text("import unittest\nclass T(unittest.TestCase):\n    def testBase(self):\n        pass\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    (repo / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text(
        "import unittest\nclass T(unittest.TestCase):\n    def testBase(self):\n        pass\n    def testAnonWildcard(self):\n        self.assertRaises(ValueError, lambda: 1)\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: wildcard")
    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    intent = analyze_historical_intent(disc, disc.candidates[0])
    names = [sp.test_name for sp in intent.test_specs]
    assert "testAnonWildcard" in names


def test_ast_guided_special_probes_and_package_tier2_diff(tmp_path: Path) -> None:
    src_old = "def check(s):\n    if s.__class__ is str:\n        return s\n    return s.html()\n"
    src_new = "def check(s):\n    if type(s) is str:\n        return s\n    return s.html()\n"
    fn_o = ast.parse(src_old).body[0]
    fn_n = ast.parse(src_new).body[0]
    assert isinstance(fn_o, ast.FunctionDef) and isinstance(fn_n, ast.FunctionDef)
    generated = explore_callable_inputs([fn_o, fn_n], ["s"], [], set(), {})
    assert any(
        isinstance(g.inputs.get("s"), dict) and g.inputs["s"].get("__tracelens_proxy__") == "str_html"
        and g.origin == InputOrigin.STATISTICALLY_INFERRED
        for g in generated
    )

    pkg_old, pkg_new = tmp_path / "pkg_old", tmp_path / "pkg_new"
    for p, cond in ((pkg_old, "s.__class__ is str"), (pkg_new, "type(s) is str")):
        (p / "mypkg").mkdir(parents=True)
        (p / "mypkg" / "_helper.py").write_text("def wrap(x):\n    return f'<{x}>'\n", encoding="utf-8")
        (p / "mypkg" / "__init__.py").write_text(
            f"from ._helper import wrap\ndef render(s):\n    if {cond}:\n        return wrap(s)\n    if hasattr(s, '__html__'):\n        return s.__html__()\n    return wrap(str(s))\n",
            encoding="utf-8",
        )
    verdict = compare_callables_sandboxed(
        (pkg_old / "mypkg" / "__init__.py").read_text(encoding="utf-8"),
        (pkg_new / "mypkg" / "__init__.py").read_text(encoding="utf-8"),
        func_name="render",
        package_old_dir=pkg_old,
        package_new_dir=pkg_new,
        module_name="mypkg",
    )
    assert verdict.status == VerdictStatus.DIFFERENT
    assert verdict.verified_witness is not None
