"""Characterisation tests for compute_predictive_impact before the C-12 refactor.

These tests pin the current public behaviour (scores, factors, actions,
limitations, validation and side-effect safety) so the function can be split
into helpers without changing results.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import subprocess

import pytest

from tracelens.contracts import (
    DomainAssumption,
    ExecutionRecord,
    MutantStatus,
    MutationResult,
    MutationSite,
    PredictiveImpactReport,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact import compute_predictive_impact
from tracelens.impact import scorer as scorer_module
from tracelens.source.discovery import discover_project
from tracelens.source.graph import build_project_graph, compute_change_impact


def _git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _init_repo(repo: pathlib.Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "c12@example.com")
    _git(repo, "config", "user.name", "C12")


def _write(repo: pathlib.Path, rel: str, text: str) -> pathlib.Path:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _build_fixture_repo(tmp_path: pathlib.Path) -> tuple[pathlib.Path, str, str]:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "pkg").mkdir()
    (repo / "tests").mkdir()
    _write(repo, "pkg/__init__.py", "")
    _write(
        repo,
        "pkg/core.py",
        "def critical_calc(x):\n"
        "    if x >= 10:\n"
        "        return x * 2\n"
        "    return x\n\n"
        "def stable_helper(y):\n"
        "    return y + 1\n\n"
        "class Service:\n"
        "    def adjust(self, v):\n"
        "        return critical_calc(v)\n",
    )
    _write(repo, "pkg/legacy.py", "def obsolete_fn(x):\n    return x - 1\n")
    _write(
        repo,
        "pkg/caller.py",
        "from pkg.core import critical_calc\n"
        "from pkg.legacy import obsolete_fn\n\n"
        "def run_flow(v):\n"
        "    return critical_calc(v)\n\n"
        "def run_legacy(v):\n"
        "    return obsolete_fn(v)\n",
    )
    _write(
        repo,
        "tests/test_core.py",
        "from pkg.caller import run_flow\n"
        "from pkg.core import stable_helper\n\n"
        "def test_flow():\n"
        "    assert run_flow(12) == 24\n"
        "    assert stable_helper(1) == 2\n",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial baseline")
    base = _git(repo, "rev-parse", "HEAD")

    _write(
        repo,
        "pkg/core.py",
        "def critical_calc(x):\n"
        "    if x >= 11:\n"
        "        return x * 2\n"
        "    return x\n\n"
        "def stable_helper(y):\n"
        "    return y + 1\n\n"
        "class Service:\n"
        "    def adjust(self, v):\n"
        "        return critical_calc(v)\n",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "fix: hotfix boundary in critical_calc")

    _write(
        repo,
        "pkg/core.py",
        "def critical_calc(x):\n"
        "    if x > 10:\n"
        "        return x * 3\n"
        "    return x\n\n"
        "def stable_helper(y):\n"
        "    return y + 1\n\n"
        "class Service:\n"
        "    def adjust(self, v):\n"
        "        return critical_calc(v)\n",
    )
    (repo / "pkg/legacy.py").unlink()
    _write(
        repo,
        "pkg/caller.py",
        "from pkg.core import critical_calc\n\n"
        "def run_flow(v):\n"
        "    return critical_calc(v)\n",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "bug regression in critical_calc")
    head = _git(repo, "rev-parse", "HEAD")
    return repo, base, head


def _fixture_signals() -> tuple[SemanticVerdict, MutationResult, MutationResult, ExecutionRecord]:
    verdict = SemanticVerdict(
        expr_old="def critical_calc(x): ...",
        expr_new="def critical_calc(x): ...",
        status=VerdictStatus.DIFFERENT,
        reason="diverged on x=10",
        assumptions=DomainAssumption(var_types={"x": "int"}),
        solver_backend="z3",
        verified_witness={"x": 10},
        replay_outcome=ReplayOutcome(
            inputs={"x": 10},
            old_value_repr="20",
            new_value_repr="10",
            diverged=True,
        ),
    )
    survived = MutationResult(
        site=MutationSite("pkg/core.py", 0, "cmp", 0, 2, 2, "x > 10"),
        mut_src_segment="x >= 10",
        status=MutantStatus.SURVIVED,
        attributed_tests=("test_flow",),
        semantic_verdict=verdict,
    )
    killed = MutationResult(
        site=MutationSite("pkg/core.py", 0, "arith", 0, 3, 3, "x * 3"),
        mut_src_segment="x * 4",
        status=MutantStatus.KILLED,
        attributed_tests=("test_flow",),
    )
    runtime = ExecutionRecord(
        run_id="run-0001",
        timestamp_utc="2026-12-26T00:00:00Z",
        entry="pkg/caller.py",
        mode="script",
        fingerprint="fp",
        exit_status=1,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="a",
        stderr_sha256="b",
        inputs={},
        functions_executed=(
            ("pkg/core.py", "critical_calc"),
            ("pkg/caller.py", "run_flow"),
            ("pkg/core.py", "stable_helper"),
        ),
        exceptions=(
            {
                "file": "pkg/core.py",
                "func": "critical_calc",
                "type": "ValueError",
                "uncaught": True,
            },
        ),
        duration_ms=250.0,
    )
    return verdict, survived, killed, runtime


def _run_fixture_report(repo: pathlib.Path, base: str, head: str) -> PredictiveImpactReport:
    verdict, survived, killed, runtime = _fixture_signals()
    return compute_predictive_impact(
        str(repo),
        base_rev=base,
        head_rev=head,
        src=".",
        runtime_records=[runtime],
        mutation_results=[survived, killed],
        semantic_verdicts=[verdict],
        semantic_metadata=[{"file": "pkg/core.py", "symbol": "critical_calc", "lineno": 2}],
        max_commits=10,
    )


def _snapshot_files(repo: pathlib.Path) -> dict[str, bytes]:
    return {
        str(p.relative_to(repo)): p.read_bytes()
        for p in sorted(repo.rglob("*"))
        if p.is_file() and ".git" not in p.parts
    }


def test_c12_characterization_full_report_is_stable(tmp_path: pathlib.Path) -> None:
    """Lock the complete report for a representative git change with all six signals."""
    repo, base, head = _build_fixture_repo(tmp_path)
    before = _snapshot_files(repo)

    report = _run_fixture_report(repo, base, head)
    assert isinstance(report, PredictiveImpactReport)
    assert report.repo_root == str(repo.resolve())
    assert report.base_rev == base and report.head_rev == head
    assert report.schema_version == "1.0.0"
    assert report.limitations == ()

    by_symbol = {s.symbol: s for s in report.symbol_scores}
    assert by_symbol["critical_calc"].score == 77.5
    assert by_symbol["critical_calc"].risk_tier == "critical"
    assert any(s.file == "pkg/caller.py" for s in report.symbol_scores)
    assert report.file_scores[0]["file"] == "pkg/core.py"
    assert report.file_scores[0]["score"] == 77.5
    assert report.file_scores[0]["risk_tier"] == "critical"
    assert report.file_scores[0]["top_symbols"][0] == "critical_calc"
    assert report.recommended_actions == (
        "Prioritize critical-risk symbol 'pkg/core.py:critical_calc' "
        "(score=77.5, primary=graph_blast_radius) and run affected tests: tests/test_core.py.",
        "Kill surviving mutants in high-risk file(s): pkg/core.py.",
        "Verify semantic divergence witnesses against intended specification or add replay assertions.",
    )

    payload = report.to_dict()
    payload.pop("repo_root")
    payload["base_rev"] = "<BASE>"
    payload["head_rev"] = "<HEAD>"
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()
    assert digest == "f24beff1048e303b045b1ed2228d0f935574f31744af4993ff4d5b14c6f8b5d8"

    # Characterisation must not mutate the repository or leave artefacts.
    assert _snapshot_files(repo) == before
    assert not (repo / ".tracelens").exists()


def test_c12_characterization_handles_empty_and_non_git_repositories(tmp_path: pathlib.Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    report = compute_predictive_impact(str(empty))
    assert report.file_scores == ()
    assert report.symbol_scores == ()
    assert report.recommended_actions == ("No Python source files in scope to prioritize.",)
    assert any("not a Git repository" in lim for lim in report.limitations)

    nongit = tmp_path / "nongit"
    nongit.mkdir()
    (nongit / "app.py").write_text("def compute(x):\n    return x + 1\n", encoding="utf-8")
    report2 = compute_predictive_impact(str(nongit))
    assert report2.file_scores
    for sym_score in report2.symbol_scores:
        churn = next(f for f in sym_score.factors if f.name == "historical_churn_fix_freq")
        assert churn.score == 0.0
        assert "No git commit history available" == churn.detail


def test_c12_characterization_precomputed_inputs_bypass_recomputation(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = tmp_path / "precomputed"
    repo.mkdir()
    (repo / "app.py").write_text("def compute(x):\n    return x + 1\n", encoding="utf-8")
    source_change = discover_project(str(repo))
    project_graph = build_project_graph(str(repo))
    impact = compute_change_impact(project_graph, {"app.py": {2}}, changed_symbols=("app:compute",))
    tree_diff = {"file_diffs": {}, "cross_file_moves": [], "edits": []}

    def _fail(*_args, **_kwargs):
        raise AssertionError("precomputed path must not recompute source artifacts")

    monkeypatch.setattr(scorer_module, "discover_project", _fail)
    monkeypatch.setattr(scorer_module, "build_project_graph", _fail)
    monkeypatch.setattr(scorer_module, "diff_source_trees", _fail)
    report = compute_predictive_impact(
        str(repo),
        source_change=source_change,
        project_graph=project_graph,
        tree_diff=tree_diff,
        impact=impact,
    )
    assert report.file_scores and report.symbol_scores
    assert any("not a Git repository" in lim for lim in report.limitations)


def test_c12_characterization_catches_git_scoping_failure(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _base, _head = _build_fixture_repo(tmp_path)

    def _boom(*_args, **_kwargs):
        raise RuntimeError("simulated git scoping failure")

    monkeypatch.setattr(scorer_module, "changed_renames", _boom)
    report = compute_predictive_impact(str(repo), max_commits=5)
    assert any("Git diff scoping unavailable (simulated git scoping failure)" in lim for lim in report.limitations)
    assert report.recommended_actions


@pytest.mark.parametrize(
    "kwargs",
    [
        {"repo_root": ""},
        {"repo_root": "/tmp/bad\x00path"},
        {"repo_root": "/tmp/bad\x1fpath"},
        {"base_rev": "--upload-pack=evil"},
        {"head_rev": "HEAD..main"},
        {"src": "../outside"},
        {"src": ""},
        {"max_commits": 0},
        {"max_commits": -1},
        {"max_commits": True},
    ],
)
def test_c12_characterization_invalid_inputs_raise_value_error(
    tmp_path: pathlib.Path, kwargs: dict[str, object]
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    params: dict[str, object] = {
        "repo_root": str(repo),
        "base_rev": "HEAD",
        "head_rev": "HEAD",
        "src": ".",
    }
    params.update(kwargs)
    with pytest.raises(ValueError):
        compute_predictive_impact(**params)


def test_c12_characterization_missing_directory_raises_file_not_found(
    tmp_path: pathlib.Path,
) -> None:
    with pytest.raises(FileNotFoundError):
        compute_predictive_impact(str(tmp_path / "missing"))
