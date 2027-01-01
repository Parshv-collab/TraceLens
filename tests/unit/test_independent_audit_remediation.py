"""Regression tests for independent audit findings (C-01 onward)."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from tracelens.contracts import (
    DomainAssumption,
    ExecutionRecord,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
from tracelens.history_intel.fix_validator import HistoricalFixVerdict, validate_historical_fix
from tracelens.investigate import run_investigation
from tracelens.investigation.reproducer import _build_repro_script
from tracelens.runtime.history import save_run
from tracelens.runtime.tracer import run_traced
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy, RedactionPolicy, ResourceLimits
from tracelens.semantic.cfg_compare import compare_functions_cfg
from tracelens.semantic.diff_runner import _decode_worker_verdict, compare_callables_sandboxed
from tracelens.semantic.engine import compare_expressions
from tracelens.semantic.function_lift import compare_functions
from tracelens.semantic.replay import replay_function_in_subprocess
from tracelens.source.discovery import discover_project
from tracelens.synthesis.test_synth import (
    SynthesizedTest,
    render_test_file,
    synthesize_regression_tests_from_verdicts,
)


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout


def _init_repo(root: Path, files: dict[str, str]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    _git(root, "init")
    _git(root, "config", "user.email", "audit@example.com")
    _git(root, "config", "user.name", "Audit")
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "init")


def test_c01_read_only_prevents_tier2_execution_with_allow_execution_policy(tmp_path: Path) -> None:
    _init_repo(tmp_path, {"pkg/__init__.py": "", "pkg/m.py": "def f(xs):\n    return sum(xs)\n"})
    (tmp_path / "pkg/m.py").write_text(
        "import time\ntime.sleep(1.2)\ndef f(xs):\n    return [x + 1 for x in xs]\n",
        encoding="utf-8",
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "change")
    res = run_investigation(
        str(tmp_path),
        base_rev="HEAD~1",
        head_rev="HEAD",
        read_only=True,
        policy=ExecutionPolicy(allow_execution=True),
    )
    assert all(v.solver_backend != "sandbox-diff" for v in res.semantic_verdicts)
    assert any("read_only=True overrides" in lim for lim in res.limitations)


def test_c07_validate_history_alone_enables_historical_execution(tmp_path: Path) -> None:
    _init_repo(
        tmp_path,
        {
            "calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
            "test_calc.py": "from calc import add\ndef test_add():\n    assert add(1, 2) == 3\n",
        },
    )
    (tmp_path / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n", encoding="utf-8"
    )
    (tmp_path / "test_calc.py").write_text(
        "from calc import add\ndef test_add():\n    assert add(3, 2) == 1\n", encoding="utf-8"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "fix: correct subtraction")
    res = run_investigation(
        str(tmp_path),
        base_rev="HEAD~1",
        head_rev="HEAD",
        read_only=False,
        validate_history=True,
    )
    hv = res.to_dict().get("historical_validations") or []
    assert hv
    assert "Execution disabled by policy" not in (hv[0].get("evidence_summary") or "")


def test_c02_method_property_reproducer_uses_instance(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_repo(
        tmp_path,
        {
            "pkgbox/__init__.py": "",
            "pkgbox/box.py": (
                "class Box:\n"
                "    def __init__(self):\n"
                "        self._v = 1\n"
                "    @property\n"
                "    def val(self):\n"
                "        return self._v\n"
            ),
        },
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    replay = {
        "old_value_repr": "1",
        "new_value_repr": "2",
        "old_exception": None,
        "new_exception": None,
        "diverged": True,
        "error": None,
    }
    script = _build_repro_script("pkgbox/box.py", "Box.val", {"self___v": 0}, replay)
    assert "from pkgbox.box import val" not in script
    ns: dict = {}
    exec(compile(script, "<method-repro>", "exec"), ns)
    ns["test_minimal_repro"]()


def test_c03_json_literals_are_valid_python(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_repo(
        tmp_path,
        {
            "pkgjson/__init__.py": "",
            "pkgjson/mod.py": "def fn(x=None, y=True, z='hello'):\n    return (x, y, z)\n",
        },
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    replay = {
        "old_value_repr": "(None, True, 'hello')",
        "new_value_repr": "(1, True, 'hello')",
        "old_exception": None,
        "new_exception": None,
        "diverged": True,
        "error": None,
    }
    script = _build_repro_script("pkgjson/mod.py", "fn", {"x": None, "y": True, "z": "hello"}, replay)
    ns: dict = {}
    exec(compile(script, "<json-repro>", "exec"), ns)
    ns["test_minimal_repro"]()


def test_c04_positional_only_parameters_are_positional(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_repo(
        tmp_path,
        {"pkgpos/__init__.py": "", "pkgpos/pos.py": "def f(x, /):\n    return x\n"},
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    replay = {
        "old_value_repr": "0",
        "new_value_repr": "1",
        "old_exception": None,
        "new_exception": None,
        "diverged": True,
        "error": None,
    }
    script = _build_repro_script("pkgpos/pos.py", "f", {"x": 0}, replay)
    ns: dict = {}
    exec(compile(script, "<posonly-repro>", "exec"), ns)
    ns["test_minimal_repro"]()


def test_c05_exception_reproducer_checks_message(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_repo(
        tmp_path,
        {"pkgexc/__init__.py": "", "pkgexc/mod.py": "def f(x):\n    raise ValueError('bad')\n"},
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    replay = {
        "old_value_repr": None,
        "new_value_repr": "0",
        "old_exception": "ValueError: bad",
        "new_exception": None,
        "diverged": True,
        "error": None,
    }
    script = _build_repro_script("pkgexc/mod.py", "f", {"x": 1}, replay)
    ns: dict = {}
    exec(compile(script, "<exc-repro>", "exec"), ns)
    ns["test_minimal_repro"]()

    wrong = dict(replay, old_exception="ValueError: different")
    wrong_script = _build_repro_script("pkgexc/mod.py", "f", {"x": 1}, wrong)
    ns2: dict = {}
    exec(compile(wrong_script, "<exc-repro-wrong>", "exec"), ns2)
    with pytest.raises(AssertionError):
        ns2["test_minimal_repro"]()


def test_c13_tier2_raising_property_and_printing_constructors() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old = (
        "class Box:\n"
        "    @property\n"
        "    def val(self):\n"
        "        raise ValueError('old')\n"
    )
    new = (
        "class Box:\n"
        "    @property\n"
        "    def val(self):\n"
        "        return 2\n"
    )
    assert compare_callables_sandboxed(old, new, func_name="Box.val", sandbox=sb).status == VerdictStatus.DIFFERENT

    old_print = (
        "class Box:\n"
        "    @property\n"
        "    def val(self):\n"
        "        print('noisy')\n"
        "        return 1\n"
    )
    assert compare_callables_sandboxed(old_print, new, func_name="Box.val", sandbox=sb).status == VerdictStatus.DIFFERENT

    old_init = (
        "class A:\n"
        "    def __init__(self):\n"
        "        print('init')\n"
        "        self.x = 1\n"
        "    def m(self):\n"
        "        return self.x\n"
    )
    new_init = old_init.replace("self.x = 1", "self.x = 2")
    assert compare_callables_sandboxed(old_init, new_init, func_name="A.m", sandbox=sb).status == VerdictStatus.DIFFERENT


def test_c13_malformed_worker_output_is_controlled() -> None:
    verdict = _decode_worker_verdict(
        "def f(x):\n    return x\n", "def f(x):\n    return x + 1\n", DomainAssumption(),
        "not json at all", [{"inputs": {"x": 1}}],
    )
    assert verdict.status == VerdictStatus.UNSUPPORTED


def test_c14_replay_and_cfg_positional_only_parameters() -> None:
    old = "def f(x, /):\n    return x\n"
    new = "def f(x, /):\n    return x + 1\n"
    outcome = replay_function_in_subprocess(old, new, "f", {"x": 1})
    assert outcome.diverged is True
    assert outcome.old_exception is None and outcome.new_exception is None

    old_def = "def f(x, /, y=1):\n    return x + y\n"
    new_def = "def f(x, /, y=2):\n    return x + y\n"
    assert compare_functions_cfg(old_def, new_def).status == VerdictStatus.DIFFERENT
    assert compare_functions(old_def, new_def).status == VerdictStatus.DIFFERENT


def test_c15_replay_generators_compare_materialized_values() -> None:
    same = "def g():\n    yield 1\n"
    assert replay_function_in_subprocess(same, same, "g", {}).diverged is False
    changed = "def g():\n    yield 2\n"
    assert replay_function_in_subprocess(same, changed, "g", {}).diverged is True
    infinite = "def g():\n    while True:\n        yield 1\n"
    outcome = replay_function_in_subprocess(infinite, infinite, "g", {})
    assert outcome.diverged is False


def test_c16_replay_handles_property_and_classmethod_state() -> None:
    old_prop = (
        "class Box:\n"
        "    def __init__(self):\n"
        "        self._v = 1\n"
        "    @property\n"
        "    def val(self):\n"
        "        return self._v\n"
    )
    new_prop = old_prop.replace("self._v = 1", "self._v = 2")
    assert replay_function_in_subprocess(old_prop, new_prop, "val", {}, is_method=True).diverged is True

    old_cls = (
        "class A:\n"
        "    @classmethod\n"
        "    def tag(cls):\n"
        "        return cls.__name__\n"
    )
    new_cls = (
        "class A:\n"
        "    @classmethod\n"
        "    def tag(cls):\n"
        "        return cls.__name__ + '!'\n"
    )
    assert replay_function_in_subprocess(old_cls, new_cls, "tag", {}, is_method=True).diverged is True


def test_c17_historical_property_fix_is_not_a_typeerror_false_negative(tmp_path: Path) -> None:
    root = tmp_path
    _git(root, "init")
    _git(root, "config", "user.email", "audit@example.com")
    _git(root, "config", "user.name", "Audit")
    (root / "box.py").write_text(
        "class Box:\n"
        "    def __init__(self):\n"
        "        self._v = 1\n"
        "    @property\n"
        "    def val(self):\n"
        "        return self._v\n",
        encoding="utf-8",
    )
    _git(root, "add", ".")
    _git(root, "commit", "-m", "base")
    (root / "box.py").write_text(
        "class Box:\n"
        "    def __init__(self):\n"
        "        self._v = 1\n"
        "    @property\n"
        "    def val(self):\n"
        "        return self._v + 1\n",
        encoding="utf-8",
    )
    _git(root, "add", ".")
    _git(root, "commit", "-m", "fix: property value")
    disc = discover_historical_fix_candidates(str(root), base_rev="HEAD~1", head_rev="HEAD")
    assert disc.candidates
    result = validate_historical_fix(
        disc,
        disc.candidates[0],
        file_path="box.py",
        func_name="Box.val",
        allow_execution=True,
        sandbox=OsSandbox(),
    )
    assert result.classification != HistoricalFixVerdict.FIX_NOT_CONFIRMED
    for obs in [*result.pre_fix_observations, *result.post_fix_observations]:
        assert "not callable" not in (obs.exception_msg or "")


def test_c18_synthesis_property_and_posonly_and_verified_rendering() -> None:
    old_prop = (
        "class Box:\n"
        "    def __init__(self):\n"
        "        self._v = 1\n"
        "    @property\n"
        "    def val(self):\n"
        "        return self._v\n"
    )
    new_prop = old_prop.replace("self._v = 1", "self._v = 2")
    prop_verdict = SemanticVerdict(
        expr_old=old_prop, expr_new=new_prop, status=VerdictStatus.DIFFERENT, reason="audit",
        verified_witness={},
        replay_outcome=ReplayOutcome(inputs={}, diverged=True, old_value_repr="1", new_value_repr="2"),
    )
    prop_tests = synthesize_regression_tests_from_verdicts(
        [prop_verdict], "box", function_name="Box.val", class_name="Box",
        old_source=old_prop, new_source=new_prop, framework="pytest",
    )
    assert all("pytest.raises(TypeError)" not in t.code for t in prop_tests)
    assert any(t.verified_kills_mutant and "obj.val" in t.code for t in prop_tests)

    old_fn = "def f(x, /):\n    return x\n"
    new_fn = "def f(x, /):\n    return x + 1\n"
    fn_verdict = SemanticVerdict(
        expr_old=old_fn, expr_new=new_fn, status=VerdictStatus.DIFFERENT, reason="audit",
        verified_witness={"x": 0},
        replay_outcome=ReplayOutcome(inputs={"x": 0}, diverged=True, old_value_repr="0", new_value_repr="1"),
    )
    fn_tests = synthesize_regression_tests_from_verdicts(
        [fn_verdict], "pos", function_name="f",
        old_source=old_fn, new_source=new_fn, framework="pytest",
    )
    assert all("pytest.raises(TypeError)" not in t.code for t in fn_tests)
    assert any(t.verified_kills_mutant and "f(0)" in t.code for t in fn_tests)
    rendered = render_test_file(fn_tests)
    assert "pytest.raises(TypeError)" not in rendered

    unverified = SynthesizedTest(
        name="test_unverified", file="x.py", lineno=1, function_name="f", witness={},
        code="def test_unverified():\n    assert True\n", framework="pytest",
        verified_passes_original=True, verified_kills_mutant=False,
    )
    assert "test_unverified" not in render_test_file([unverified])
    assert "test_unverified" in render_test_file([unverified], include_unverified=True)


def test_c06_stale_runtime_record_is_excluded_from_payload(tmp_path: Path) -> None:
    _init_repo(
        tmp_path,
        {"pkg/__init__.py": "", "pkg/m.py": "def f(x: int) -> int:\n    return 1 if x > 0 else 0\n"},
    )
    sc = discover_project(str(tmp_path))
    rec = ExecutionRecord(
        run_id="run-0001", timestamp_utc="2026-01-01T00:00:00Z", entry="pkg/m.py", mode="script",
        fingerprint=sc.fingerprint, exit_status=1, complete=True, truncated=False, timed_out=False,
        interrupted=False, stdout_sha256=None, stderr_sha256=None, inputs={},
        exceptions=(
            {"file": "pkg/m.py", "func": "f", "type": "ZeroDivisionError", "message": "stale old failure", "uncaught": True},
        ),
    )
    save_run(str(tmp_path), sc, rec)
    (tmp_path / "pkg/m.py").write_text(
        "def f(x: int) -> int:\n    return 2 if x > 0 else 0\n", encoding="utf-8"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "fix")
    res = run_investigation(str(tmp_path), base_rev="HEAD~1", head_rev="HEAD", read_only=False)
    data = res.to_dict()
    assert len(data["runtime_records"]) == 0
    assert any("stale runtime record" in lim for lim in res.limitations)


def test_c09_redaction_uses_token_boundaries() -> None:
    policy = RedactionPolicy()
    for name in ("tokenizer", "secretary", "path_tokenizer", "author", "author_name"):
        assert policy.is_sensitive_name(name) is False, name
    for name in ("token", "secret", "auth_token", "oauth", "password", "api_key", "privateKey"):
        assert policy.is_sensitive_name(name) is True, name


def test_c08_unrelated_explicit_raise_does_not_change_message_policy() -> None:
    old = (
        "def f(x: bool) -> int:\n"
        "    if x is False:\n"
        '        raise ValueError("x")\n'
        '    return x < "a"\n'
    )
    new = (
        "def f(x: bool) -> int:\n"
        "    if x is False:\n"
        '        raise ValueError("x")\n'
        '    return x > "a"\n'
    )
    dom = DomainAssumption(var_types={"x": "bool"}, allow_str_container=True)
    cfg = compare_functions_cfg(old, new, dom)
    expr = compare_expressions('x < "a"', 'x > "a"', dom)
    assert cfg.status == expr.status

    # Explicit raise message changes remain behaviourally significant.
    assert compare_functions_cfg(
        'def g() -> None:\n    raise ValueError("old")\n',
        'def g() -> None:\n    raise ValueError("new")\n',
    ).status == VerdictStatus.DIFFERENT


def test_c11_interactive_tracing_enforces_timeout(tmp_path: Path) -> None:
    (tmp_path / "entry.py").write_text("import time\ntime.sleep(3)\n", encoding="utf-8")
    t0 = time.monotonic()
    rec = run_traced(
        str(tmp_path), entry="entry.py", limits=ResourceLimits(timeout_s=0.4), interactive=True
    )
    assert (time.monotonic() - t0) < 2.0
    assert rec.timed_out is True
