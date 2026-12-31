"""Integration tests for Stage 2 Wiring (C1-C4 -> EvidenceGraph, investigate, CLI)."""

from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from tracelens.cli import main as cli_main
from tracelens.contracts import (
    DependencyReport,
    DependencyRiskFinding,
    DependencySpec,
    DriftAlert,
    DriftReport,
    ExecutionRecord,
    FlakinessReport,
    FlakyTestFinding,
    PredictiveImpactReport,
    RiskFactor,
    SymbolRiskScore,
    investigation_result_from_dict,
)
from tracelens.correlation import build_correlated_report, build_evidence_graph, verify_evidence_integrity
from tracelens.drift import capture_drift_baseline
from tracelens.investigate import run_investigation
from tracelens.runtime.history import save_run
from tracelens.runtime.tracer import run_traced
from tracelens.security import ExecutionPolicy, sha256_json
from tracelens.source.discovery import discover_project
from tracelens.source.graph import build_project_graph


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


def _make_stage2_repo(tmp_path: pathlib.Path, name: str = "s2_repo") -> tuple[pathlib.Path, str, str, pathlib.Path, pathlib.Path]:
    repo = tmp_path / name
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "tests").mkdir()

    sentinel_entry = tmp_path / f"{name}_entry_ran.txt"
    sentinel_test = tmp_path / f"{name}_test_ran.txt"

    (repo / "requirements.txt").write_text("packaging>=20.0\n", encoding="utf-8")
    (repo / "calc.py").write_text(
        "import packaging\n\n"
        "def fee(x):\n"
        "    if x >= 10:\n"
        "        return 0\n"
        "    return 5\n",
        encoding="utf-8",
    )
    (repo / "app_entry.py").write_text(
        "import pathlib\n"
        "from calc import fee\n"
        f"SENTINEL = pathlib.Path({str(sentinel_entry)!r})\n\n"
        "def main():\n"
        "    return fee(10)\n\n"
        "if __name__ == '__main__':\n"
        "    SENTINEL.write_text('RAN', encoding='utf-8')\n"
        "    print(main())\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "import pathlib\n"
        "import random\n"
        "from calc import fee\n\n"
        "def test_fee_ok():\n"
        f"    pathlib.Path({str(sentinel_test)!r}).write_text('RAN', encoding='utf-8')\n"
        "    _ = random.randint(1, 2)\n"
        "    assert fee(20) == 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "c1: baseline")

    (repo / "requirements.txt").write_text("packaging>=21.0\n", encoding="utf-8")
    (repo / "calc.py").write_text(
        "import packaging\n\n"
        "def fee(x):\n"
        "    if x > 10:\n"
        "        return 0\n"
        "    return 5\n",
        encoding="utf-8",
    )
    c2 = _git_commit(repo, "c2: threshold and major dep bump")
    return repo, c1, c2, sentinel_entry, sentinel_test


# =============================================================================
# 1. EvidenceGraph C1-C4 nodes, edges, & no-dangling-edge invariant
# =============================================================================


def test_evidence_graph_stage2_nodes_edges_and_no_dangling_invariant(tmp_path):
    proj = tmp_path / "g_proj"
    proj.mkdir()
    (proj / "mod.py").write_text("import packaging\ndef fn(x):\n    return x + 1\n", encoding="utf-8")
    (proj / "tests").mkdir()
    (proj / "tests" / "test_mod.py").write_text("def test_x():\n    assert True\n", encoding="utf-8")

    cs = discover_project(str(proj))
    pg = build_project_graph(str(proj))
    rt_rec = ExecutionRecord(
        run_id="run-0001",
        timestamp_utc="2026-12-26T00:00:00Z",
        entry="mod.py",
        mode="script",
        fingerprint=cs.fingerprint,
        exit_status=0,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="aa",
        stderr_sha256="bb",
        inputs={},
        functions_executed=(("mod.py", "fn"),),
    )

    pred = PredictiveImpactReport(
        repo_root=str(proj),
        base_rev="HEAD",
        head_rev="HEAD",
        file_scores=({"file": "mod.py", "score": 62.5},),
        symbol_scores=(
            SymbolRiskScore(
                symbol="mod:fn",
                file="mod.py",
                lineno=2,
                score=62.5,
                risk_tier="high",
                factors=(RiskFactor("ast_diff_magnitude", 50.0, 0.2, "modified"),),
                affected_tests=("tests/test_mod.py",),
            ),
        ),
        recommended_actions=("Review mod.py:fn",),
        limitations=(),
    )
    drift = DriftReport(
        project_dir=str(proj),
        baseline_label="default",
        runs_compared=3,
        regression_probability=0.75,
        alerts=(DriftAlert("DRIFT-1", "duration_ms", "warning", 10.0, 35.0, 25.0, "Latency spike"),),
        domain_diffs={},
        caveats=(),
    )
    flaky = FlakinessReport(
        project_dir=str(proj),
        runs_executed=3,
        static_only=False,
        findings=(
            FlakyTestFinding(
                nodeid="tests/test_mod.py::test_x",
                file="tests/test_mod.py",
                pass_count=2,
                fail_count=1,
                flaky=True,
                duration_stddev_ms=1.2,
                root_causes=("randomness",),
                evidence=("flipped",),
                quarantine_recommended=True,
            ),
        ),
        static_hints=({"file": "tests/test_mod.py", "category": "randomness", "lineno": 1, "detail": "random"},),
        limitations=(),
    )
    deps = DependencyReport(
        project_dir=str(proj),
        dependencies=(DependencySpec("packaging", ">=21.0", "requirements.txt", "26.0"),),
        findings=(
            DependencyRiskFinding(
                package="packaging",
                risk_kind="major_bump",
                severity="warning",
                summary="Major bump 20 -> 21",
                old_spec=">=20.0",
                new_spec=">=21.0",
                impacted_files=("mod.py",),
                impacted_symbols=("mod:fn",),
            ),
        ),
        unused_or_missing=(),
        offline_mode=True,
    )

    # Case A: With full source/runtime context -> edges emitted and all targets resolve
    rep_full = build_correlated_report(
        str(proj),
        source_change=cs,
        source_graph=pg,
        runtime_records=[rt_rec],
        predictive_impact=pred,
        drift_report=drift,
        flakiness_report=flaky,
        dependency_report=deps,
    )
    ic_full = verify_evidence_integrity(rep_full)
    assert ic_full.valid is True
    assert ic_full.dangling_edges == ()
    assert rep_full.summary_metrics["integrity_check"]["valid"] is True

    nodes_full = rep_full.evidence_graph["nodes"]
    edges_full = rep_full.evidence_graph["edges"]
    kinds = {n["kind"] for n in nodes_full}
    assert {"predictive_impact", "drift_alert", "flakiness_finding", "dependency_risk"}.issubset(kinds)

    rels = {e["relation"] for e in edges_full}
    assert {"prioritizes", "drifts_from", "flakes_in", "depends_on"}.issubset(rels)

    # Verify report_sha256 incorporates Stage 2 graph additions cleanly
    expected_sha = sha256_json(
        {
            "provenance": rep_full.provenance.to_dict(),
            "findings": [f.to_dict() for f in rep_full.findings],
            "summary_metrics": rep_full.summary_metrics,
            "limitations": rep_full.limitations,
            "evidence_graph": rep_full.evidence_graph,
            "contradictions": rep_full.contradictions,
            "timeline": rep_full.timeline,
        }
    )
    assert rep_full.report_sha256 == expected_sha

    # Case B: Without source_change / source_graph / runtime_records -> no-dangling-edge invariant holds!
    graph_isolated = build_evidence_graph(
        predictive_impact=pred,
        drift_report=drift,
        flakiness_report=flaky,
        dependency_report=deps,
    )
    iso_ids = {n.evidence_id for n in graph_isolated.nodes}
    for edge in graph_isolated.edges:
        assert edge.source_id in iso_ids
        assert edge.target_id in iso_ids
    rep_iso = build_correlated_report(
        str(proj),
        predictive_impact=pred,
        drift_report=drift,
        flakiness_report=flaky,
        dependency_report=deps,
    )
    assert verify_evidence_integrity(rep_iso).valid is True


# =============================================================================
# 2. run_investigation() default vs opt-in AST-only guarantees for C1-C4
# =============================================================================


def test_run_investigation_stage2_ast_only_defaults_and_opt_ins(tmp_path):
    repo, c1, c2, sentinel_entry, sentinel_test = _make_stage2_repo(tmp_path, "inv_s2")

    # 1. Default AST-only mode: C1 runs automatically; C2/C3/C4 do not execute target code or tests
    inv_default = run_investigation(str(repo), base_rev=c1, head_rev=c2, entry="app_entry.py", read_only=True)
    assert not sentinel_entry.exists()
    assert not sentinel_test.exists()
    assert "predictive_impact" in inv_default.impact_analysis
    assert inv_default.drift_report is None
    assert inv_default.flakiness_report is None
    assert inv_default.dependency_report is None
    assert verify_evidence_integrity(inv_default).valid is True

    # 2. Opt-in static C3 (include_flakiness=True) + C4 (include_dependencies=True) under allow_execution=False
    inv_static = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c2,
        entry="app_entry.py",
        read_only=True,
        include_flakiness=True,
        include_dependencies=True,
        policy=ExecutionPolicy(allow_execution=False),
    )
    assert not sentinel_entry.exists()
    assert not sentinel_test.exists()
    assert inv_static.flakiness_report is not None
    assert inv_static.flakiness_report["static_only"] is True
    assert inv_static.flakiness_report["runs_executed"] == 0
    assert inv_static.dependency_report is not None
    assert inv_static.dependency_report["offline_mode"] is True
    assert verify_evidence_integrity(inv_static).valid is True

    # 3. run_flakiness=True rejected under ExecutionPolicy(allow_execution=False)
    with pytest.raises(ValueError, match="ExecutionPolicy"):
        run_investigation(
            str(repo),
            base_rev=c1,
            head_rev=c2,
            run_flakiness=True,
            policy=ExecutionPolicy(allow_execution=False),
        )

    # 4. Passive drift detection runs without executing entry when baseline + stored run exist
    cs = discover_project(str(repo))
    rec = run_traced(str(repo), entry="app_entry.py", fingerprint=cs.fingerprint)
    saved = save_run(str(repo), cs, rec)
    sentinel_entry.unlink(missing_ok=True)
    capture_drift_baseline(str(repo), label="default", runs=[saved])

    inv_passive_drift = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c2,
        entry="app_entry.py",
        run_runtime=False,
    )
    assert not sentinel_entry.exists()
    assert inv_passive_drift.drift_report is not None
    assert verify_evidence_integrity(inv_passive_drift).valid is True

    # 5. Live run_flakiness=True with allow_execution=True executes tests
    inv_live_flaky = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c2,
        run_flakiness=True,
        include_dependencies=True,
        policy=ExecutionPolicy(allow_execution=True),
    )
    assert sentinel_test.exists()
    assert inv_live_flaky.flakiness_report is not None
    assert inv_live_flaky.flakiness_report["static_only"] is False
    assert inv_live_flaky.flakiness_report["runs_executed"] >= 2
    assert verify_evidence_integrity(inv_live_flaky).valid is True

    # Round-trip InvestigationResult preservation including Stage 2 fields
    d = inv_live_flaky.to_dict()
    rehydrated = investigation_result_from_dict(json.loads(json.dumps(d)))
    assert rehydrated.to_dict() == d


# =============================================================================
# 3. CLI subcommands: impact, drift, flakiness, deps
# =============================================================================


def test_cli_stage2_subcommands_end_to_end(tmp_path, capsys):
    repo, c1, c2, sentinel_entry, sentinel_test = _make_stage2_repo(tmp_path, "cli_s2")

    # 1. `tracelens impact`
    assert cli_main(["impact", str(repo), "--base", c1, "--head", c2, "--src", ".", "--max-commits", "5", "--top", "3", "--json"]) == 0
    imp_json = json.loads(capsys.readouterr().out)
    assert imp_json["base_rev"] == c1
    assert imp_json["head_rev"] == c2
    assert len(imp_json["symbol_scores"]) <= 3
    assert not sentinel_entry.exists()

    assert cli_main(["impact", str(repo), "--base", c1, "--head", c2]) == 0
    assert capsys.readouterr().out.strip()

    # 2. `tracelens drift` (capture baseline from stored run, then detect)
    cs = discover_project(str(repo))
    rec = run_traced(str(repo), entry="app_entry.py", fingerprint=cs.fingerprint)
    save_run(str(repo), cs, rec)

    assert cli_main(["drift", str(repo), "--baseline", "default", "--capture-baseline", "--json"]) == 0
    cap_out = json.loads(capsys.readouterr().out)
    assert cap_out["label"] == "default"

    assert cli_main(["drift", str(repo), "--baseline", "default", "--window", "5", "--json"]) == 0
    drift_out = json.loads(capsys.readouterr().out)
    assert drift_out["baseline_label"] == "default"
    assert "regression_probability" in drift_out

    assert cli_main(["drift", str(repo), "--baseline", "default"]) == 0
    assert capsys.readouterr().out.strip()

    # 3. `tracelens flakiness` (static-only by default, --execute opts in, -k, --filter, runs bounds)
    sentinel_test.unlink(missing_ok=True)
    assert cli_main(["flakiness", str(repo), "--tests", "tests", "--json"]) == 0
    flaky_default = json.loads(capsys.readouterr().out)
    assert flaky_default["static_only"] is True
    assert not sentinel_test.exists()

    assert cli_main(["flakiness", str(repo), "--tests", "tests", "--static-only", "--json"]) == 0
    flaky_static = json.loads(capsys.readouterr().out)
    assert flaky_static["static_only"] is True
    assert not sentinel_test.exists()

    assert cli_main(["flakiness", str(repo), "--tests", "tests", "--execute", "--runs", "2", "--runner", "pytest", "-k", "test_fee_ok", "--json"]) == 0
    flaky_k = json.loads(capsys.readouterr().out)
    assert flaky_k["static_only"] is False
    assert flaky_k["runs_executed"] == 2
    assert sentinel_test.exists()

    assert cli_main(["flakiness", str(repo), "--tests", "tests", "--runs", "2", "--filter", "test_fee_ok"]) == 0
    assert capsys.readouterr().out.strip()

    # Validation bounds: runs < 1, runs > 20, invalid -k/--filter return exit code 2
    assert cli_main(["flakiness", str(repo), "--runs", "0"]) == 2
    assert cli_main(["flakiness", str(repo), "--runs", "21"]) == 2
    assert cli_main(["flakiness", str(repo), "-k", "a;id"]) == 2
    assert cli_main(["flakiness", str(repo), "--filter", "-v"]) == 2
    capsys.readouterr()

    # 4. `tracelens deps`
    assert cli_main(["deps", str(repo), "--base", c1, "--head", c2, "--src", ".", "--json"]) == 0
    deps_json = json.loads(capsys.readouterr().out)
    assert deps_json["offline_mode"] is True
    assert any(d["name"] == "packaging" for d in deps_json["dependencies"])
    assert any(f["risk_kind"] == "major_bump" for f in deps_json["findings"])

    assert cli_main(["deps", str(repo), "--base", c1, "--head", c2]) == 0
    assert capsys.readouterr().out.strip()
