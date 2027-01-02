"""Characterization tests for Milestone R4: Investigation Pipeline (`tracelens.investigate`)."""

from __future__ import annotations

import os
import pathlib
import subprocess

import pytest

from tracelens.contracts import (
    ChangeIntentContract,
    DomainAssumption,
    EpistemicStatus,
    ExecutionRecord,
    InvestigationResult,
    MutantStatus,
    MutationResult,
    MutationSite,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.investigate import (
    _compute_classification_summary,
    _domain_assumption_from_dict,
    _module_name_from_rel,
    _nodes_edges_from_graph_dict,
    _resolve_output_path,
    _semantic_verdict_from_dict,
    run_investigation,
)
from tracelens.security import ExecutionPolicy, ResourceLimits


def _git(cwd: pathlib.Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def _init_git_repo(repo: pathlib.Path) -> tuple[str, str]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@tracelens.local")
    _git(repo, "config", "user.name", "TraceLens Test")

    pkg = repo / "pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "calc.py").write_text(
        "def discount(price: int) -> int:\n"
        "    if price >= 100:\n"
        "        return price - 10\n"
        "    return price\n",
        encoding="utf-8",
    )
    tests = repo / "tests"
    tests.mkdir()
    (tests / "test_calc.py").write_text(
        "from pkg.calc import discount\n\n"
        "def test_discount_under_threshold():\n"
        "    assert discount(50) == 50\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    c1 = _git(repo, "rev-parse", "HEAD")

    (pkg / "calc.py").write_text(
        "def discount(price: int) -> int:\n"
        "    if price > 100:\n"
        "        return price - 10\n"
        "    return price\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "change threshold >= to >")
    c2 = _git(repo, "rev-parse", "HEAD")
    return c1, c2


def test_run_investigation_git_diff_with_optional_stages(tmp_path: pathlib.Path) -> None:
    repo = tmp_path / "repo"
    c1, c2 = _init_git_repo(repo)
    capsule_out = tmp_path / "out" / "cap.json"
    contract = ChangeIntentContract(
        contract_id="INT-1",
        title="Keep 100 discounted",
    )

    res = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c2,
        src="pkg",
        tests_dir="tests",
        bisect_on_regression=True,
        read_only=True,
        intent_contract=contract,
        export_capsule_path=str(capsule_out),
        include_flakiness=True,
        include_dependencies=True,
    )

    assert isinstance(res, InvestigationResult)
    assert res.investigation_id.startswith("INV-")
    assert any(v.status == VerdictStatus.DIFFERENT for v in res.semantic_verdicts)
    assert capsule_out.is_file()
    assert res.flakiness_report is not None
    assert res.dependency_report is not None
    assert len(res.intent_assessments) >= 1
    assert not (repo / ".tracelens").exists()


def test_run_investigation_uncommitted_working_tree_diff(tmp_path: pathlib.Path) -> None:
    repo = tmp_path / "repo"
    _, c2 = _init_git_repo(repo)
    (repo / "pkg" / "calc.py").write_text(
        "def discount(price: int) -> int:\n"
        "    if price > 200:\n"
        "        return price - 10\n"
        "    return price\n",
        encoding="utf-8",
    )

    res = run_investigation(
        str(repo),
        base_rev=c2,
        head_rev=c2,
        src="pkg",
        tests_dir="tests",
        read_only=True,
    )
    assert any(v.status == VerdictStatus.DIFFERENT for v in res.semantic_verdicts)


@pytest.mark.smoke
def test_run_investigation_non_git_dir_degrades_gracefully(tmp_path: pathlib.Path) -> None:
    nongit = tmp_path / "nongit"
    nongit.mkdir()
    (nongit / "app.py").write_text("def f(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

    res = run_investigation(str(nongit), src=".", tests_dir="tests", read_only=True)
    assert isinstance(res, InvestigationResult)
    assert any("not a Git repository" in lim for lim in res.limitations)


def test_run_investigation_validation_and_policy_errors(tmp_path: pathlib.Path) -> None:
    repo = tmp_path / "repo"
    c1, c2 = _init_git_repo(repo)

    with pytest.raises(ValueError, match="Invalid repo_root"):
        run_investigation("bad\x00path")

    with pytest.raises(FileNotFoundError):
        run_investigation(str(tmp_path / "missing"))

    with pytest.raises(ValueError, match="Cannot specify both"):
        run_investigation(
            str(repo),
            intent_contract_path=str(tmp_path / "c.json"),
            intent_contract=ChangeIntentContract(contract_id="INT-2", title="t"),
        )

    with pytest.raises(ValueError, match="Invalid intent contract path"):
        run_investigation(str(repo), intent_contract_path="bad\x00intent.json")

    with pytest.raises(ValueError, match="read_only=True"):
        run_investigation(
            str(repo),
            base_rev=c1,
            head_rev=c2,
            read_only=True,
            export_capsule_path=str(repo / "cap.json"),
        )

    disallowed = ExecutionPolicy(allow_execution=False, limits=ResourceLimits())
    with pytest.raises(ValueError, match="disallowed by ExecutionPolicy"):
        run_investigation(str(repo), run_runtime=True, policy=disallowed)


def test_run_investigation_stage_fallbacks(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    c1, c2 = _init_git_repo(repo)

    def _boom_incremental(*args, **kwargs):
        raise PermissionError("read-only fs")

    def _boom_diff(*args, **kwargs):
        raise RuntimeError("git diff error")

    monkeypatch.setattr("tracelens.investigate.discover_project_incremental", _boom_incremental)
    monkeypatch.setattr("tracelens.investigate.analyze_commit_diff", _boom_diff)

    res = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c2,
        src="pkg",
        tests_dir="missing_tests",
        run_runtime=True,
        run_mutation=True,
        entry=None,
        read_only=False,
    )
    assert any("Source index cache not writable" in lim for lim in res.limitations)
    assert any("run_runtime=True specified without entry script" in lim for lim in res.limitations)
    assert any("Historical commit diff failed" in lim for lim in res.limitations)
    assert any("not found; mutation testing skipped" in lim for lim in res.limitations)


def test_helper_conversions_and_output_path_guards(tmp_path: pathlib.Path) -> None:
    dom = _domain_assumption_from_dict(
        {
            "var_types": {"x": "int"},
            "int_bounds": [-5, 5],
            "modelled_domain": "int_bool_none",
            "bounded_exhaustive": True,
        }
    )
    assert isinstance(dom, DomainAssumption)
    assert dom.int_bounds == (-5, 5)
    assert dom.bounded_exhaustive is True
    assert _domain_assumption_from_dict("not-a-dict") == DomainAssumption()

    verdict = _semantic_verdict_from_dict(
        {
            "expr_old": "x > 0",
            "expr_new": "x >= 0",
            "status": "INVALID_STATUS",
            "replay_outcome": {
                "inputs": {"x": 0},
                "old_value_repr": "False",
                "new_value_repr": "True",
                "diverged": True,
            },
        }
    )
    assert verdict.status == VerdictStatus.UNKNOWN
    assert verdict.replay_outcome is not None
    assert verdict.replay_outcome.diverged is True

    assert _module_name_from_rel("src/pkg/mod.py", "src") == "pkg.mod"
    assert _module_name_from_rel("pkg/__init__.py", ".") == "pkg"

    nodes, edges, contradictions, timeline = _nodes_edges_from_graph_dict(
        {
            "nodes": [
                {
                    "evidence_id": "EV-1",
                    "department": "B",
                    "epistemic_status": "unknown_status",
                    "kind": "verdict",
                    "title": "t",
                    "summary": "s",
                }
            ],
            "edges": [
                {
                    "edge_id": "ED-1",
                    "source_id": "EV-1",
                    "target_id": "EV-2",
                    "relation": "supports",
                }
            ],
            "contradictions": [
                {"contradiction_id": "C-1", "evidence_ids": ["EV-1"], "category": "c", "summary": "s"}
            ],
            "timeline": [{"seq": 1, "department": "E", "event_type": "commit", "summary": "init"}],
        }
    )
    assert nodes[0].epistemic_status == EpistemicStatus.HYPOTHESIS
    assert edges[0].edge_id == "ED-1"
    assert contradictions[0].contradiction_id == "C-1"
    assert timeline[0].seq == 1

    with pytest.raises(ValueError):
        _resolve_output_path("")
    with pytest.raises(ValueError):
        _resolve_output_path("bad\x00file.json")
    resolved = _resolve_output_path(os.path.join(str(tmp_path), "report.json"))
    assert resolved.endswith("report.json")


def test_compute_classification_summary_categories() -> None:
    eq_verdict = SemanticVerdict(
        expr_old="a",
        expr_new="b",
        status=VerdictStatus.EQUIVALENT,
        reason="equiv",
        assumptions=DomainAssumption(),
        solver_backend="z3",
    )
    diff_verdict = SemanticVerdict(
        expr_old="a",
        expr_new="b",
        status=VerdictStatus.DIFFERENT,
        reason="diff",
        assumptions=DomainAssumption(),
        verified_witness={"x": 0},
    )
    mut = MutationResult(
        site=MutationSite(
            file="pkg/a.py",
            idx=0,
            kind="cmp",
            arg=0,
            lineno=10,
            end_lineno=10,
            orig_src=">",
        ),
        mut_src_segment=">=",
        status=MutantStatus.SURVIVED,
        attributed_tests=("tests/test_a.py::test_one",),
        detail="survived",
        semantic_verdict=diff_verdict,
    )
    rec = ExecutionRecord(
        run_id="run-1",
        timestamp_utc="2026-01-01T00:00:00Z",
        entry="app.py",
        mode="trace",
        fingerprint="fp-1",
        exit_status=1,
        complete=False,
        truncated=True,
        timed_out=False,
        interrupted=False,
        stdout_sha256=None,
        stderr_sha256=None,
        inputs={},
        missing_event_reasons=("truncated",),
    )

    summary = _compute_classification_summary(
        semantic_verdicts=[eq_verdict, diff_verdict],
        semantic_metadata=[
            {"file": "pkg/a.py", "symbol": "eq_fn", "lineno": 1, "end_lineno": 3},
            {"file": "pkg/a.py", "symbol": "diff_fn", "lineno": 5, "end_lineno": 12},
        ],
        mutation_results=[mut],
        runtime_records=[rec],
        runtime_comparison=None,
        line_map={("pkg/a.py", 10): ["tests/test_a.py::test_one"]},
        imp_lines=set(),
        baseline_tests_failed=False,
        changed_tests_files=[],
        impact=None,
        project_graph=None,
    )
    assert summary["counts"]["equivalent_refactor"] == 1
    assert summary["counts"]["confirmed_regression"] == 1
    assert summary["counts"]["test_gap"] == 1
    assert summary["counts"]["unknown_unsupported"] == 1
