"""Characterization tests verifying subprocess acceleration preserves clean-repo & isolation invariants."""

from __future__ import annotations

import pathlib
import re
import subprocess

import pytest

import tracelens.semantic.function_lift as sem_fn
from tracelens.contracts import DomainAssumption
from tracelens.flakiness import analyze_flakiness
from tracelens.mutation._fast_exec import ForkedTestRunner, can_use_forked_executor
from tracelens.mutation.coverage import build_coverage
from tracelens.mutation.operators import check_mutant_equivalence, find_sites
from tracelens.mutation.runner import run_mutants
from tracelens.runtime.tracer import run_traced
from tracelens.security import ExecutionPolicy, RedactionPolicy, ResourceLimits
from tracelens.synthesis.test_synth import synthesize_tests_from_mutations


def test_subprocess_tools_leave_zero_pycache_and_preserve_classification(tmp_path: pathlib.Path) -> None:
    repo = tmp_path / "clean_proj"
    (repo / "tests").mkdir(parents=True)
    src_text = (
        "def gate(x):\n"
        "    if x >= 10:\n"
        "        return 1\n"
        "    return 0\n"
    )
    (repo / "mod.py").write_text(src_text, encoding="utf-8")
    (repo / "app.py").write_text("from mod import gate\nprint(gate(5), gate(12))\n", encoding="utf-8")
    (repo / "tests" / "test_mod.py").write_text(
        "from mod import gate\n"
        "def test_low():\n"
        "    assert gate(2) == 0\n"
        "def test_high():\n"
        "    assert gate(15) == 1\n",
        encoding="utf-8",
    )

    # 1. Runtime tracer must not write __pycache__ into target repo
    rec = run_traced(str(repo), entry="app.py", limits=ResourceLimits(timeout_s=5.0))
    assert rec.exit_status == 0
    assert list(repo.rglob("__pycache__")) == []

    # 2. Coverage + mutation + test synthesis (pytest) must leave zero caches in repo & match classification
    lm, imp, dur = build_coverage(str(repo), "tests", ".", runner="pytest")
    assert ("mod.py", 2) in lm
    sites = find_sites(src_text, None, "mod.py")
    items = [(s, "ALL" if (s.file, s.lineno) in imp else tuple(lm.get((s.file, s.lineno), ()))) for s in sites]
    results = run_mutants(
        str(repo), "tests", items, {"mod.py": src_text}, max(5.0, 3.0 * dur),
        jobs=2, src=".", semantic_check=True, runner="pytest",
    )
    statuses = {(r.site.lineno, r.site.kind, r.mut_src_segment): r.status.value for r in results}
    assert any(st == "survived" for st in statuses.values())

    synth = synthesize_tests_from_mutations(str(repo), {"mod.py": src_text}, results, framework="pytest")
    assert any(t.verified_passes_original and t.verified_kills_mutant for t in synth)
    assert list(repo.rglob("__pycache__")) == []
    assert list(repo.rglob(".pytest_cache")) == []

    # 3. Flakiness analyzer must not pollute target repo with __pycache__ or .pytest_cache
    flk = analyze_flakiness(
        str(repo), tests_dir="tests", runs=2, runner="pytest",
        policy=ExecutionPolicy(allow_execution=True),
    )
    assert flk.runs_executed == 2
    assert list(repo.rglob("__pycache__")) == []
    assert list(repo.rglob(".pytest_cache")) == []


def test_forked_executor_parity_timeout_and_monkeypatch_fallback(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not can_use_forked_executor():
        pytest.skip("ForkedTestRunner unavailable on this platform")

    (tmp_path / "test_ok.py").write_text("def test_pass():\n    assert 2 + 2 == 4\n", encoding="utf-8")
    (tmp_path / "test_fail.py").write_text("def test_bad():\n    assert 2 + 2 == 5\n", encoding="utf-8")
    (tmp_path / "test_err.py").write_text("def broken(:\n", encoding="utf-8")
    (tmp_path / "test_hang.py").write_text(
        "import time\ndef test_slow():\n    time.sleep(5)\n", encoding="utf-8"
    )

    env = RedactionPolicy().sanitize_env(overrides={"PYTHONPATH": str(tmp_path)})
    lim = ResourceLimits(timeout_s=0.4, max_memory_mb=512)
    with ForkedTestRunner("pytest", str(tmp_path), env, lim) as runner:
        rc_ok, out_ok = runner.run(["-x", "-q", "--no-header", "-o", f"cache_dir={tmp_path}/pc", "test_ok.py"], timeout_s=5.0)
        assert rc_ok == 0
        assert b"passed" in out_ok

        rc_fail, out_fail = runner.run(["-x", "-q", "--no-header", "-o", f"cache_dir={tmp_path}/pc", "test_fail.py"], timeout_s=5.0)
        assert rc_fail == 1
        assert b"AssertionError" in out_fail or b"assert" in out_fail

        rc_err, out_err = runner.run(["-x", "-q", "--no-header", "-o", f"cache_dir={tmp_path}/pc", "test_err.py"], timeout_s=5.0)
        assert rc_err in (2, 3, 4, 5)
        assert b"ERROR collecting" in out_err or b"SyntaxError" in out_err

        with pytest.raises(subprocess.TimeoutExpired):
            runner.run(["-x", "-q", "--no-header", "-o", f"cache_dir={tmp_path}/pc", "test_hang.py"], timeout_s=0.4)

        # Supervisor remains healthy after timeout and can still execute subsequent checks cleanly
        rc_after, _ = runner.run(["-x", "-q", "--no-header", "-o", f"cache_dir={tmp_path}/pc", "test_ok.py"], timeout_s=5.0)
        assert rc_after == 0

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: None)
    assert can_use_forked_executor() is False


def test_redaction_and_equivalence_cache_soundness(monkeypatch: pytest.MonkeyPatch) -> None:
    pol = RedactionPolicy()
    assert pol.redact_text("auth=1234") == "[REDACTED]"
    assert pol.redact_text("auth=123") == "auth=123"
    assert pol.redact_text("private_key='mysecretval'") == "[REDACTED]"
    assert pol.redact_text("ordinary clean identifier string") == "ordinary clean identifier string"
    custom = RedactionPolicy(secret_patterns=(re.compile(r"XYZ-\d+"),))
    assert custom.redact_text("id=XYZ-99") == "id=[REDACTED]"

    src = "def f(x):\n    if x >= 10:\n        return 1\n    return 0\n"
    sites = find_sites(src, None, "m.py")
    v1 = check_mutant_equivalence(src, sites[0])
    v2 = check_mutant_equivalence(src, sites[0])
    assert v1 == v2

    # Different DomainAssumption must NOT reuse prior cache entry (stale key prevention)
    dom_custom = DomainAssumption(var_types={"x": "int"}, int_bounds=(15, 20))
    v_bounded = check_mutant_equivalence(src, sites[0], assumptions=dom_custom)
    assert v_bounded is not None and v_bounded != v1

    # Monkeypatching compare_functions bypasses equivalence cache
    calls = {"n": 0}
    orig_fn = sem_fn.compare_functions
    monkeypatch.setattr(
        sem_fn,
        "compare_functions",
        lambda *a, **k: (calls.__setitem__("n", calls["n"] + 1) or orig_fn(*a, **k)),
    )
    check_mutant_equivalence(src, sites[0])
    assert calls["n"] == 1


