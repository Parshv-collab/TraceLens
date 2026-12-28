"""Black-box unit and security tests for C1 Predictive Change-Impact Intelligence."""

from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from tracelens.contracts import (
    SCHEMA_VERSION,
    DomainAssumption,
    ExecutionRecord,
    MutantStatus,
    MutationResult,
    MutationSite,
    PredictiveImpactReport,
    ReplayOutcome,
    RiskFactor,
    SemanticVerdict,
    SymbolRiskScore,
    VerdictStatus,
)
from tracelens.impact import compute_predictive_impact
from tracelens.source.discovery import discover_project
from tracelens.source.graph import build_project_graph, compute_change_impact


def _init_git_repo(path: pathlib.Path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def _git_commit(path: pathlib.Path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def test_c1_predictive_impact_ranks_high_risk_symbol_above_low_risk(tmp_path):
    repo = tmp_path / "c1_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "tests").mkdir()

    (repo / "core.py").write_text(
        "def critical_calc(x):\n"
        "    if x >= 10:\n"
        "        return x * 2\n"
        "    return x\n"
        "\n"
        "def stable_helper(y):\n"
        "    return y + 1\n",
        encoding="utf-8",
    )
    (repo / "caller.py").write_text(
        "from core import critical_calc\n\n"
        "def run_flow(v):\n"
        "    return critical_calc(v)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_core.py").write_text(
        "from caller import run_flow\n"
        "from core import stable_helper\n\n"
        "def test_flow():\n"
        "    assert run_flow(12) == 24\n"
        "    assert stable_helper(1) == 2\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "initial baseline")

    # Churn + fix keyword commits on core.py
    (repo / "core.py").write_text(
        "def critical_calc(x):\n"
        "    if x >= 11:\n"
        "        return x * 2\n"
        "    return x\n"
        "\n"
        "def stable_helper(y):\n"
        "    return y + 1\n",
        encoding="utf-8",
    )
    _git_commit(repo, "fix: hotfix boundary in critical_calc")

    (repo / "core.py").write_text(
        "def critical_calc(x):\n"
        "    if x > 10:\n"
        "        return x * 3\n"
        "    return x\n"
        "\n"
        "def stable_helper(y):\n"
        "    return y + 1\n",
        encoding="utf-8",
    )
    c3 = _git_commit(repo, "bug regression in critical_calc")

    verdict_diff = SemanticVerdict(
        expr_old="def critical_calc(x): ...",
        expr_new="def critical_calc(x): ...",
        status=VerdictStatus.DIFFERENT,
        reason="diverged on x=10",
        assumptions=DomainAssumption(var_types={"x": "int"}),
        solver_backend="z3",
        verified_witness={"x": 10},
        replay_outcome=ReplayOutcome(inputs={"x": 10}, old_value_repr="20", new_value_repr="10", diverged=True),
    )
    mut_surv = MutationResult(
        site=MutationSite("core.py", 0, "cmp", 0, 2, 2, "x > 10"),
        mut_src_segment="x >= 10",
        status=MutantStatus.SURVIVED,
        attributed_tests=("test_flow",),
        semantic_verdict=verdict_diff,
    )
    rt_rec = ExecutionRecord(
        run_id="run-0001",
        timestamp_utc="2026-12-26T00:00:00Z",
        entry="caller.py",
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
        functions_executed=(("core.py", "critical_calc"), ("caller.py", "run_flow")),
        exceptions=({"file": "core.py", "func": "critical_calc", "type": "ValueError", "uncaught": True},),
        duration_ms=250.0,
    )

    rep = compute_predictive_impact(
        str(repo),
        base_rev=c1,
        head_rev=c3,
        src=".",
        runtime_records=[rt_rec],
        mutation_results=[mut_surv],
        semantic_verdicts=[verdict_diff],
        semantic_metadata=[{"file": "core.py", "symbol": "critical_calc", "lineno": 1}],
        max_commits=10,
    )

    assert isinstance(rep, PredictiveImpactReport)
    assert rep.schema_version == SCHEMA_VERSION
    assert rep.base_rev == c1
    assert rep.head_rev == c3
    assert len(rep.symbol_scores) >= 1
    assert len(rep.file_scores) >= 1

    expected_factors = {
        "ast_diff_magnitude",
        "graph_blast_radius",
        "mutation_survival_density",
        "semantic_divergence_risk",
        "runtime_hotspot_score",
        "historical_churn_fix_freq",
    }
    by_sym = {s.symbol.split(":")[-1]: s for s in rep.symbol_scores}
    assert "critical_calc" in by_sym
    crit = by_sym["critical_calc"]
    assert isinstance(crit, SymbolRiskScore)
    assert 0.0 <= crit.score <= 100.0
    assert crit.risk_tier in {"critical", "high", "medium", "low"}
    assert {f.name for f in crit.factors} == expected_factors
    assert all(isinstance(f, RiskFactor) and 0.0 <= f.score <= 100.0 for f in crit.factors)
    assert abs(sum(f.weight for f in crit.factors) - 1.0) < 1e-6

    if "stable_helper" in by_sym:
        assert crit.score > by_sym["stable_helper"].score

    # Verify JSON round-trip
    d = rep.to_dict()
    assert json.loads(json.dumps(d)) == d


def test_c1_non_git_fallback_and_precomputed_inputs(tmp_path):
    proj = tmp_path / "nongit"
    proj.mkdir()
    (proj / "app.py").write_text("def compute(x):\n    return x + 1\n", encoding="utf-8")

    cs = discover_project(str(proj))
    pg = build_project_graph(str(proj))
    imp = compute_change_impact(pg, {"app.py": {2}}, changed_symbols=("app:compute",))

    rep = compute_predictive_impact(
        str(proj),
        source_change=cs,
        project_graph=pg,
        tree_diff={"file_diffs": {}, "cross_file_moves": [], "edits": []},
        impact=imp,
    )
    assert isinstance(rep, PredictiveImpactReport)
    assert any("git" in lim.lower() or "churn" in lim.lower() for lim in rep.limitations)
    for sym_score in rep.symbol_scores:
        hist_f = next(f for f in sym_score.factors if f.name == "historical_churn_fix_freq")
        assert hist_f.score == 0.0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"repo_root": "/tmp/bad\x00path"},
        {"base_rev": "--upload-pack=evil"},
        {"head_rev": "HEAD..main"},
        {"src": "../outside"},
    ],
)
def test_c1_security_input_validation(tmp_path, kwargs):
    repo = tmp_path / "sec_repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    params = {"repo_root": str(repo), "base_rev": "HEAD", "head_rev": "HEAD", "src": "."}
    params.update(kwargs)
    with pytest.raises(ValueError):
        compute_predictive_impact(**params)
