"""Adversarial hardening tests for tracer, source graph, flakiness, impact scorer, and service."""

from __future__ import annotations

import pathlib

import pytest

from tracelens.flakiness.analyzer import _parse_junit_xml, analyze_flakiness
from tracelens.impact.scorer import compute_predictive_impact
from tracelens.runtime.tracer import run_traced
from tracelens.security import ExecutionPolicy, RedactionPolicy, ResourceLimits
from tracelens.service import svc_export_capsule, svc_replay_capsule
from tracelens.source.graph import build_project_graph


def test_source_graph_resilient_to_deep_ast_binary_and_empty_repo(tmp_path: pathlib.Path) -> None:
    empty_repo = tmp_path / "empty_repo"
    empty_repo.mkdir()
    g_empty = build_project_graph(str(empty_repo))
    assert g_empty.symbols == {}

    hostile = tmp_path / "hostile_graph"
    hostile.mkdir()
    deep_expr = "x" + (" + x" * 2500)
    (hostile / "deep.py").write_text(f"def f(x):\n    return {deep_expr}\n", encoding="utf-8")
    (hostile / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    (hostile / "binary.py").write_bytes(b"x = 1\x00\xff\xfe")
    (hostile / "good.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

    g = build_project_graph(str(hostile))
    assert "good:ok" in g.symbols


def test_flakiness_resilient_to_deep_ast_and_nan_junit_time(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "flaky_hostile"
    proj.mkdir()
    tests_dir = proj / "tests"
    tests_dir.mkdir()
    deep_expr = "x" + (" + 1" * 2500)
    (tests_dir / "test_deep.py").write_text(f"def test_deep(x=1):\n    assert {deep_expr} > 0\n", encoding="utf-8")
    (tests_dir / "test_broken.py").write_text("def test_bad(:\n", encoding="utf-8")

    rep = analyze_flakiness(
        str(proj),
        tests_dir="tests",
        policy=ExecutionPolicy(allow_execution=False),
        static_only=True,
    )
    assert rep.static_only is True

    xml_path = tmp_path / "junit.xml"
    xml_path.write_text(
        '<testsuite tests="2">'
        '<testcase classname="tests.test_a" name="test_nan" time="nan" />'
        '<testcase classname="tests.test_a" name="test_inf" time="inf" />'
        "</testsuite>",
        encoding="utf-8",
    )
    recs = _parse_junit_xml(str(xml_path), str(proj), {}, RedactionPolicy())
    assert len(recs) == 2
    assert all(r["duration_ms"] == 0.0 for r in recs)


def test_tracer_handles_nonzero_exit_timeout_unserializable_and_missing_entry(tmp_path: pathlib.Path) -> None:
    proj = tmp_path / "rt_proj"
    proj.mkdir()
    (proj / "fail_unserializable.py").write_text(
        "class BadRepr:\n"
        "    def __repr__(self):\n"
        "        raise RuntimeError('repr boom')\n\n"
        "def work():\n"
        "    obj = BadRepr()\n"
        "    return obj\n\n"
        "work()\n"
        "raise SystemExit(3)\n",
        encoding="utf-8",
    )
    rec = run_traced(str(proj), entry="fail_unserializable.py", limits=ResourceLimits(timeout_s=5.0))
    assert rec.exit_status == 3

    (proj / "hang.py").write_text("while True:\n    pass\n", encoding="utf-8")
    rec_to = run_traced(str(proj), entry="hang.py", limits=ResourceLimits(timeout_s=0.3))
    assert rec_to.timed_out is True
    assert rec_to.complete is False

    with pytest.raises(FileNotFoundError):
        run_traced(str(proj), entry="does_not_exist.py")


def test_impact_scorer_and_service_capsule_edge_cases(tmp_path: pathlib.Path) -> None:
    empty = tmp_path / "empty_impact"
    empty.mkdir()
    rep = compute_predictive_impact(str(empty))
    assert rep.symbol_scores == ()

    bad_json = tmp_path / "not_obj.json"
    bad_json.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        svc_export_capsule(str(bad_json), str(tmp_path / "out.json"))

    with pytest.raises(ValueError):
        svc_replay_capsule("bad\x00path.json")
