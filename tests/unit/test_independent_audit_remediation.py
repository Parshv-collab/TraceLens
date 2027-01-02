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


def test_c01_read_only_prevents_unauthorised_tier2_execution(tmp_path: Path) -> None:
    _init_repo(tmp_path, {"pkg/__init__.py": "", "pkg/m.py": "def f(xs):\n    return sum(xs)\n"})
    (tmp_path / "pkg/m.py").write_text(
        "import time\ntime.sleep(1.2)\ndef f(xs):\n    return [x + 1 for x in xs]\n",
        encoding="utf-8",
    )
    res = run_investigation(str(tmp_path), read_only=True)
    assert all(v.solver_backend != "sandbox-diff" for v in res.semantic_verdicts)
    assert any("Tier-2 sandbox differential fallback skipped" in lim for lim in res.limitations)
    assert not (tmp_path / ".tracelens").exists()


def test_c01_explicit_execution_policy_still_opts_in_under_read_only(tmp_path: Path) -> None:
    _init_repo(tmp_path, {"pkg/__init__.py": "", "pkg/m.py": "def f(xs):\n    return sum(xs)\n"})
    (tmp_path / "pkg/m.py").write_text(
        "def f(xs):\n    return [x + 1 for x in xs]\n",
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
    assert any(v.solver_backend == "sandbox-diff" for v in res.semantic_verdicts)
    assert not (tmp_path / ".tracelens").exists()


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
        read_only=True,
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


def test_b01_stage6c_appmap_collection_errors_are_not_tp() -> None:
    import json
    from pathlib import Path

    base = Path("docs/validation/artifacts_stage6c")
    results = json.loads((base / "stage6c_results.json").read_text(encoding="utf-8"))
    error_records = [r for r in results["records"]["AppMap"] if r["status"] == "error"]
    for rec in error_records:
        raw = (base / "raw_runs/appmap" / f"{rec['case_id']}.txt").read_text(encoding="utf-8")
        assert rec["predicted_positive"] is False
        assert rec["applicable"] is False
        assert rec["core_evidence_fields"] == []
        if rec.get("metadata", {}).get("collection_error"):
            assert "ModuleNotFoundError" in raw or "error collecting" in raw.lower()
    # In the fresh Stage 6C run AppMap collected all selected test files; the
    # invariant above must still cover any error record if a future run has one.
    assert all(r["status"] in ("equivalent", "unknown", "regression", "timeout", "error", "not_evaluated") for r in results["records"]["AppMap"])


def test_b01_appmap_collection_error_classifier() -> None:
    from benchmarks.stage6b.adapters import _pytest_collection_error

    assert _pytest_collection_error("1 error during collection\nModuleNotFoundError: No module named 'pretend'", 2)
    assert _pytest_collection_error("ERROR collecting tests/test_x.py", 1)
    assert not _pytest_collection_error("1 failed\nAssertionError: expected 1", 1)
    assert not _pytest_collection_error("", 0)


def test_b02_tracelens_unknown_with_graph_gets_only_explanation() -> None:
    from benchmarks.stage6b.adapters import _score_tl_core

    inv = {
        "nodes": [{"id": "n1"}],
        "edges": [{"src": "n1", "dst": "n2"}],
        "reproducers": [{"script": "print(1)"}],
        "historical_validations": [
            {
                "classification": "UNVERIFIED_HISTORICAL_FIX",
                "contract_violated": False,
                "reproducer_inputs": {"x": 1},
                "pre_fix_observations": [{"executed": True}],
                "post_fix_observations": [{"executed": True}],
                "evidence_summary": "unverified",
            }
        ],
    }
    assert _score_tl_core(inv, {"status": "UNKNOWN", "reason": "no verdict"}) == ("explanation",)
    assert _score_tl_core(inv, {"status": "UNSUPPORTED", "reason": "unsupported"}) == ("explanation",)
    assert _score_tl_core({"nodes": [{"id": "n1"}]}, {"status": "DIFFERENT", "reason": "diff"}) == (
        "execution_path",
        "explanation",
    )


def test_b03_unverified_historical_intent_is_not_regression(monkeypatch) -> None:
    from benchmarks.stage6b import adapters
    from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase

    case = Stage6BCase(
        case_id="C6-06", repo_name="packaging", repo_url="u", fix_sha="f", parent_sha="p",
        split=DatasetSplit.HELD_OUT, title="t", ground_truth=GroundTruthLabel.CONFIRMED_REGRESSION,
        ground_truth_evidence="e", target_file="src/packaging/specifiers.py", target_func="__eq__",
        module_name="packaging.specifiers", is_method=True,
    )
    inv_d = {
        "semantic_verdicts": [{"status": "UNSUPPORTED", "reason": "Method call unsupported"}],
        "historical_validations": [
            {
                "classification": "UNVERIFIED_HISTORICAL_FIX",
                "contract_violated": False,
                "intent_kind": "DOCUMENTED_INTENT",
                "reproducer_inputs": {"other": "a"},
                "pre_fix_observations": [{"executed": True}],
                "post_fix_observations": [{"executed": True}],
                "evidence_summary": "diverged but no contract violated",
            }
        ],
        "reproducers": [],
        "nodes": [{"id": "n"}],
        "edges": [],
    }

    class _Inv:
        def to_dict(self):
            return inv_d

    monkeypatch.setattr(adapters, "run_investigation", lambda *a, **k: _Inv())
    rec = adapters.run_tracelens_case(case, cache_root=Path("/nonexistent"))
    assert rec.status != "regression"
    assert rec.predicted_positive is False
    assert rec.reproducer_valid is not True
    assert rec.core_evidence_fields == ("explanation",)
    assert rec.metadata["historical_classification"] == "UNVERIFIED_HISTORICAL_FIX"
    assert rec.metadata["v_status"] == "UNSUPPORTED"


def test_b04_scoring_excludes_error_timeout_unsupported_not_evaluated() -> None:
    from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase, ToolRunRecord
    from benchmarks.stage6b.scoring import compute_metrics

    def _case(cid: str, gt: GroundTruthLabel) -> Stage6BCase:
        return Stage6BCase(
            case_id=cid, repo_name="r", repo_url="u", fix_sha="f", parent_sha="p",
            split=DatasetSplit.HELD_OUT, title=cid, ground_truth=gt,
            ground_truth_evidence="e", target_file="f.py", target_func="f", module_name="m",
        )

    case_neg = _case("N1", GroundTruthLabel.EQUIVALENT)
    base = dict(
        tool_name="CrossHair", tool_version="1", case_id="N1", split="held_out",
        predicted_positive=False, witness=None, reproducer_valid=None,
        core_evidence_fields=("explanation",), core_evidence_completeness=1 / 6,
        extended_fields=(), runtime_s=0.1, peak_memory_kb=0.0,
    )
    records = [
        ToolRunRecord(status="error", applicable=True, **base),
        ToolRunRecord(status="timeout", applicable=True, timed_out=True, **base),
        ToolRunRecord(status="unsupported", applicable=False, **base),
        ToolRunRecord(status="not_evaluated", applicable=False, **base),
    ]
    m = compute_metrics([case_neg], records)
    assert m.applicable_cases == 0
    assert m.tn == 0 and m.fp == 0
    assert m.precision == 0.0 and m.f1 == 0.0

    # A real prediction still scores normally.
    rec_ok = ToolRunRecord(status="equivalent", applicable=True, **base)
    m2 = compute_metrics([case_neg], [rec_ok])
    assert m2.applicable_cases == 1 and m2.tn == 1 and m2.precision == 0.0


def test_b06_pynguin_missing_binary_is_not_evaluated() -> None:
    from benchmarks.stage6b.adapters import run_pynguin_case
    from benchmarks.stage6b.models import DatasetSplit, GroundTruthLabel, Stage6BCase

    case = Stage6BCase(
        case_id="C6-01", repo_name="packaging", repo_url="u", fix_sha="f", parent_sha="p",
        split=DatasetSplit.HELD_OUT, title="t", ground_truth=GroundTruthLabel.CONFIRMED_REGRESSION,
        ground_truth_evidence="e", target_file="f.py", target_func="f", module_name="m",
    )
    rec = run_pynguin_case(case, pynguin_bin="/nonexistent/pynguin")
    assert rec.status == "not_evaluated"
    assert rec.applicable is False
    assert rec.predicted_positive is False
    assert rec.core_evidence_fields == ()


def test_b07_ensure_oss_repo_rejects_wrong_origin(tmp_path: Path) -> None:
    import subprocess as sp

    from benchmarks.stage6b.dataset import ensure_oss_repo

    src = tmp_path / "src_repo"
    src.mkdir()
    _git(src, "init")
    (src / "a.txt").write_text("x", encoding="utf-8")
    _git(src, "add", ".")
    sp.run(["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "init"], check=True, capture_output=True)
    cache = tmp_path / "cache"
    repo = ensure_oss_repo("demo", str(src), cache_root=cache)
    assert (repo / ".git").is_dir()
    sp.run(["git", "-C", str(repo), "remote", "set-url", "origin", str(tmp_path / "other")], check=True, capture_output=True)
    try:
        ensure_oss_repo("demo", str(src), cache_root=cache)
    except RuntimeError as exc:
        assert "origin" in str(exc)
    else:
        raise AssertionError("wrong cache origin was accepted")


def test_b07_diff_repo_cache_rebuilds_on_tampered_marker(tmp_path: Path) -> None:
    from benchmarks.stage6c.dataset import _materialize_diff_repo

    cache = tmp_path / "cache"
    old = {"calc.py": "def f():\n    return 1\n"}
    new = {"calc.py": "def f():\n    return 2\n"}
    tests = {"test_calc.py": "from calc import f\ndef test_f():\n    assert f() == 2\n"}
    repo, parent, head = _materialize_diff_repo(cache, "demo_diff", old, new, tests)
    assert parent != head
    marker = repo / ".tracelens_diff_manifest"
    assert marker.is_file()
    marker.write_text("tampered\n", encoding="utf-8")
    repo2, parent2, head2 = _materialize_diff_repo(cache, "demo_diff", old, new, tests)
    assert repo2 == repo
    assert marker.read_text(encoding="utf-8").strip() != "tampered"
    assert parent2 != head2


def test_c10_old_collection_error_does_not_validate_historical_fix(tmp_path: Path) -> None:
    import subprocess as sp

    from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
    from tracelens.history_intel.fix_validator import _materialize_tree
    from tracelens.history_intel.intent_analyzer import analyze_historical_intent
    from tracelens.history_intel.test_diff_validator import run_changed_tests_sandboxed
    from tracelens.sandbox import OsSandbox

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "T")
    (repo / "app.py").write_text("def f(:\n    return 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_f():\n    from app import f\n    assert f() == 0\n", encoding="utf-8")
    _git(repo, "add", ".")
    sp.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "init"], check=True, capture_output=True)
    (repo / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_f():\n    from app import f\n    assert f() == 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    sp.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "fix: repair syntax"], check=True, capture_output=True)
    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = disc.candidates[0]
    intent = analyze_historical_intent(disc, cand)
    res = run_changed_tests_sandboxed(
        disc, cand, "app.py", "f", intent_record=intent, sandbox=OsSandbox(),
        materialize_fn=_materialize_tree,
    )
    assert res is not None
    assert res["validated"] is False
    assert res["old_outcome"] == "collection_error"


def test_c10_changed_fixture_and_data_are_staged_consistently(tmp_path: Path) -> None:
    import subprocess as sp

    from tracelens.history_intel.bug_discovery import discover_historical_fix_candidates
    from tracelens.history_intel.fix_validator import _materialize_tree
    from tracelens.history_intel.intent_analyzer import analyze_historical_intent
    from tracelens.history_intel.test_diff_validator import run_changed_tests_sandboxed
    from tracelens.sandbox import OsSandbox

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@t")
    _git(repo, "config", "user.name", "T")
    (repo / "app.py").write_text("def val(x):\n    return x\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "conftest.py").write_text(
        "import pathlib, pytest\n@pytest.fixture\ndef expected():\n    return int(pathlib.Path(__file__).with_name('data').joinpath('expected.txt').read_text())\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_app.py").write_text("def test_val(expected):\n    from app import val\n    assert val(10) == 10\n", encoding="utf-8")
    _git(repo, "add", ".")
    sp.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "init"], check=True, capture_output=True)
    (repo / "app.py").write_text("def val(x):\n    return x + 1\n", encoding="utf-8")
    (repo / "tests" / "data").mkdir(exist_ok=True)
    (repo / "tests" / "data" / "expected.txt").write_text("11\n", encoding="utf-8")
    (repo / "tests" / "conftest.py").write_text(
        "import pathlib, pytest\n@pytest.fixture\ndef expected():\n    return int(pathlib.Path(__file__).with_name('data').joinpath('expected.txt').read_text())\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_app.py").write_text("def test_val(expected):\n    from app import val\n    assert val(10) == expected\n", encoding="utf-8")
    _git(repo, "add", ".")
    sp.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@e", "commit", "-m", "fix: val adds one"], check=True, capture_output=True)
    disc = discover_historical_fix_candidates(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    cand = disc.candidates[0]
    intent = analyze_historical_intent(disc, cand)
    res = run_changed_tests_sandboxed(
        disc, cand, "app.py", "val", intent_record=intent, sandbox=OsSandbox(),
        materialize_fn=_materialize_tree,
    )
    assert res is not None
    assert res["old_outcome"] == "assertion_failure"
    assert res["new_outcome"] == "pass"
    assert res["validated"] is True


def test_a01_stage_orders_are_unique_and_deterministic() -> None:
    import tracelens.investigate  # noqa: F401
    from tracelens.investigation.pipeline import STAGE_REGISTRY

    orders = [s.order for s in STAGE_REGISTRY]
    assert len(orders) == len(set(orders))
    names = [s.name for s in sorted(STAGE_REGISTRY, key=lambda s: s.order)]
    assert names.index("history_validation") < names.index("causal_propagation")


def test_p01_mutation_default_jobs_are_bounded_and_parallel(monkeypatch) -> None:
    import tracelens.service as service_mod

    class _Site:
        file = "mod.py"
        lineno = 1

    called: dict[str, int] = {}

    monkeypatch.setattr(service_mod, "_collect_mutation_inputs", lambda *a, **k: ("src", "tests", {"mod.py": "x"}, [_Site()]))
    monkeypatch.setattr(service_mod, "build_coverage", lambda *a, **k: ({}, {}, 0.1))

    def _fake_run_mutants(*a, **k):
        called["jobs"] = a[5]
        return []

    monkeypatch.setattr(service_mod, "run_mutants", _fake_run_mutants)
    res = service_mod.svc_mutate("/tmp")
    assert res["results"] == []
    import os

    assert called["jobs"] == max(1, min(4, os.cpu_count() or 1))
