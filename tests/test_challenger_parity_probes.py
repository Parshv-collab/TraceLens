"""Gate 2 empirical challenger probes: CLI-vs-GUI parity, edge contracts, and benchmark differential checks."""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import sys
import threading

import pytest

from tracelens import service as svc
from tracelens.cli import main as cli_main
from tracelens.server import create_server

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]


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


def _http_req(
    port: int,
    method: str,
    path: str,
    token: str,
    body: dict | None = None,
) -> tuple[int, dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    try:
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})
    finally:
        conn.close()


def _make_pkg_project(root: pathlib.Path, *, with_git: bool) -> pathlib.Path:
    proj = root / ("git_pkg_proj" if with_git else "nongit_pkg_proj")
    (proj / "pkg").mkdir(parents=True)
    (proj / "tests").mkdir()
    (proj / "requirements.txt").write_text("packaging>=21.0\n", encoding="utf-8")
    (proj / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (proj / "app_entry.py").write_text("from pkg.calc import fee\nprint(fee(5))\n", encoding="utf-8")
    (proj / "tests" / "test_calc.py").write_text(
        "from pkg.calc import fee\n\ndef test_low():\n    assert fee(5) == 5\n",
        encoding="utf-8",
    )
    if with_git:
        (proj / "pkg" / "calc.py").write_text("def fee(x):\n    return 5\n", encoding="utf-8")
        _init_git_repo(proj)
        _git_commit(proj, "c1: base")
        (proj / "pkg" / "calc.py").write_text(
            "def fee(x):\n    if x >= 10:\n        return 0\n    return 5\n",
            encoding="utf-8",
        )
        _git_commit(proj, "c2: add tier")
    else:
        (proj / "pkg" / "calc.py").write_text(
            "def fee(x):\n    if x >= 10:\n        return 0\n    return 5\n",
            encoding="utf-8",
        )
    return proj


def test_mutation_and_synth_tests_cwd_independence_with_subdir_src(tmp_path, capsys, monkeypatch):
    """svc_mutate/svc_synth_tests and HTTP endpoints work with non-default src when server cwd != project root."""
    git_proj = _make_pkg_project(tmp_path, with_git=True)
    unrelated_cwd = tmp_path / "unrelated_server_cwd"
    unrelated_cwd.mkdir()

    # CLI baseline run inside project root
    monkeypatch.chdir(git_proj)
    assert cli_main(["mutate", "--src", "pkg", "--tests", "tests", "--base", "HEAD~1", "--semantic", "--json"]) == 0
    cli_diff_mut = json.loads(capsys.readouterr().out)

    # Server started from an unrelated working directory
    monkeypatch.chdir(unrelated_cwd)
    srv = create_server(db_path=str(tmp_path / "cwd.db"), token="tok-cwd")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_port
        # Diff-scoped mutation via HTTP from unrelated cwd
        st_m, http_diff_mut = _http_req(
            port,
            "POST",
            "/api/v1/mutation/run",
            "tok-cwd",
            {
                "project": str(git_proj),
                "src": "pkg",
                "tests": "tests",
                "base": "HEAD~1",
                "use_all": False,
                "semantic": True,
            },
        )
        assert st_m == 200
        assert http_diff_mut["summary"] == cli_diff_mut["summary"]
        assert len(http_diff_mut["results"]) == len(cli_diff_mut["results"]) > 0

        # Diff-scoped synth-tests via HTTP from unrelated cwd
        out_synth = tmp_path / "synth_diff.py"
        st_s, http_diff_syn = _http_req(
            port,
            "POST",
            "/api/v1/mutation/synth-tests",
            "tok-cwd",
            {
                "project": str(git_proj),
                "src": "pkg",
                "tests": "tests",
                "base": "HEAD~1",
                "use_all": False,
                "out": str(out_synth),
            },
        )
        assert st_s == 200
        assert http_diff_syn["count"] >= 1
        assert http_diff_syn["verified_count"] >= 1
        assert out_synth.is_file()
        assert "assert fee(" in out_synth.read_text(encoding="utf-8")

        # Full-project (--all) mutation via service from unrelated cwd
        svc_all_mut = svc.svc_mutate(str(git_proj), src="pkg", tests="tests", use_all=True, semantic=True)
        assert svc_all_mut["summary"]["total"] >= http_diff_mut["summary"]["total"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_mutate_min_score_threshold_cli_vs_http_and_terminal_exec(tmp_path, capsys, monkeypatch):
    """CLI mutate --min-score 100.0 preserves exit code 1 (both direct and via terminal/exec); HTTP preserves JSON."""
    nongit_proj = _make_pkg_project(tmp_path, with_git=False)
    monkeypatch.chdir(nongit_proj)

    rc = cli_main(["mutate", "--src", "pkg", "--tests", "tests", "--all", "--min-score", "100.0", "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    cli_payload = json.loads(out)
    assert cli_payload["summary"]["assertion_killed_score"] < 100.0

    monkeypatch.chdir(tmp_path)
    srv = create_server(db_path=str(tmp_path / "minscore.db"), token="tok-ms")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_port
        st_reg, _ = _http_req(
            port,
            "POST",
            "/api/v1/projects",
            "tok-ms",
            {"repo_path": str(nongit_proj), "src_dir": "pkg", "tests_dir": "tests"},
        )
        assert st_reg == 201

        st_m, http_mut = _http_req(
            port,
            "POST",
            "/api/v1/mutation/run",
            "tok-ms",
            {
                "project": str(nongit_proj),
                "src": "pkg",
                "tests": "tests",
                "use_all": True,
                "min_score": 100.0,
            },
        )
        assert st_m == 200
        assert http_mut["summary"]["assertion_killed_score"] == cli_payload["summary"]["assertion_killed_score"]

        st_t, term_res = _http_req(
            port,
            "POST",
            "/api/v1/terminal/exec",
            "tok-ms",
            {
                "command": "mutate --src pkg --tests tests --all --min-score 100.0 --json",
                "cwd": str(nongit_proj),
            },
        )
        assert st_t == 200
        assert term_res["returncode"] == 1
        term_json = json.loads(term_res["stdout"])
        assert term_json["summary"]["assertion_killed_score"] == cli_payload["summary"]["assertion_killed_score"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_non_git_directory_handling_across_impact_deps_investigate_pr_analyze(tmp_path, capsys):
    """Non-git directories degrade gracefully with exit code 0 across impact, deps, investigate, and pr-analyze."""
    nongit = _make_pkg_project(tmp_path, with_git=False)

    assert cli_main(["impact", str(nongit), "--src", "pkg", "--json"]) == 0
    imp_json = json.loads(capsys.readouterr().out)
    assert any("not a Git repository" in lim for lim in imp_json["limitations"])

    assert cli_main(["deps", str(nongit), "--base", "HEAD~1", "--head", "HEAD", "--src", "pkg", "--json"]) == 0
    deps_json = json.loads(capsys.readouterr().out)
    assert len(deps_json["dependencies"]) == 1
    assert deps_json["dependencies"][0]["name"] == "packaging"

    assert cli_main(["investigate", str(nongit), "--src", "pkg", "--tests", "tests", "--read-only", "--json"]) == 0
    inv_json = json.loads(capsys.readouterr().out)
    assert inv_json["provenance"]["git_revision"] is None
    assert any("not a Git repository" in lim for lim in inv_json["limitations"])

    assert cli_main(["pr-analyze", str(nongit), "--src", "pkg", "--tests", "tests", "--json"]) == 0
    pr_json = json.loads(capsys.readouterr().out)
    assert pr_json["investigation_id"].startswith("INV-")
    assert any("not a Git repository" in lim for lim in pr_json["limitations"])


def test_reports_generate_reconstructs_stored_investigation_with_intent_and_integrity(tmp_path):
    """POST /api/v1/reports/generate reconstructs stored InvestigationResult into valid HTML, PDF, SARIF, and JSON."""
    git_proj = _make_pkg_project(tmp_path, with_git=True)
    intent_path = tmp_path / "intent.json"
    intent_path.write_text(
        json.dumps(
            {
                "contract_id": "IC-PROBE",
                "title": "Keep fee behaviour unchanged",
                "requirements": [
                    {
                        "req_id": "REQ-FEE-1",
                        "description": "fee must not regress at x=10",
                        "target_file": "pkg/calc.py",
                        "target_symbol": "fee",
                        "expected_change": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    srv = create_server(db_path=str(tmp_path / "reports.db"), token="tok-rpt")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_port
        st_inv, inv_res = _http_req(
            port,
            "POST",
            "/api/v1/investigations/run",
            "tok-rpt",
            {
                "repo": str(git_proj),
                "base": "HEAD~1",
                "head": "HEAD",
                "src": "pkg",
                "tests": "tests",
                "read_only": True,
                "intent": str(intent_path),
            },
        )
        assert st_inv == 200
        inv_id = inv_res["investigation_id"]
        assert len(inv_res["intent_assessments"]) >= 1

        # HTML
        html_out = tmp_path / "out.html"
        st_h, r_h = _http_req(
            port,
            "POST",
            "/api/v1/reports/generate",
            "tok-rpt",
            {"investigation_id": inv_id, "format": "html", "out_path": str(html_out)},
        )
        assert st_h == 200
        html_text = html_out.read_text(encoding="utf-8")
        assert "Intent-Aware Classification" in html_text
        assert "Evidence Integrity Check" in html_text
        assert r_h["format"] == "html"

        # PDF
        pdf_out = tmp_path / "out.pdf"
        st_p, r_p = _http_req(
            port,
            "POST",
            "/api/v1/reports/generate",
            "tok-rpt",
            {"investigation_id": inv_id, "format": "pdf", "out_path": str(pdf_out)},
        )
        assert st_p == 200
        assert pdf_out.read_bytes().startswith(b"%PDF-")
        assert r_p["format"] == "pdf"

        # SARIF
        sarif_out = tmp_path / "out.sarif"
        st_s, r_s = _http_req(
            port,
            "POST",
            "/api/v1/reports/generate",
            "tok-rpt",
            {"investigation_id": inv_id, "format": "sarif", "out_path": str(sarif_out)},
        )
        assert st_s == 200
        sarif_obj = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert sarif_obj["version"] == "2.1.0"
        assert len(sarif_obj["runs"][0]["results"]) >= 1
        assert r_s["format"] == "sarif"

        # JSON
        json_out = tmp_path / "out.json"
        st_j, r_j = _http_req(
            port,
            "POST",
            "/api/v1/reports/generate",
            "tok-rpt",
            {"investigation_id": inv_id, "format": "json", "out_path": str(json_out)},
        )
        assert st_j == 200
        json_obj = json.loads(json_out.read_text(encoding="utf-8"))
        assert json_obj["investigation_id"] == inv_id
        assert json_obj["report_sha256"] == inv_res["report_sha256"]
        assert r_j["format"] == "json"
    finally:
        srv.shutdown()
        srv.server_close()


def test_runtime_history_timestamp_field_parity_with_frontend_section(tmp_path):
    """Real /api/v1/runtime/history emits 'timestamp' (not 'created_at'); RuntimeSection.tsx must read it."""
    nongit = _make_pkg_project(tmp_path, with_git=False)
    srv = create_server(db_path=str(tmp_path / "rt.db"), token="tok-rt")
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        port = srv.server_port
        st_rec, _ = _http_req(
            port,
            "POST",
            "/api/v1/runtime/record",
            "tok-rt",
            {"project": str(nongit), "entry": "app_entry.py"},
        )
        assert st_rec == 200

        st_hist, hist_res = _http_req(
            port,
            "POST",
            "/api/v1/runtime/history",
            "tok-rt",
            {"project": str(nongit)},
        )
        assert st_hist == 200
        assert len(hist_res["runs"]) == 1
        run0 = hist_res["runs"][0]
        assert isinstance(run0.get("timestamp"), str) and len(run0["timestamp"]) > 0
        assert "created_at" not in run0
    finally:
        srv.shutdown()
        srv.server_close()

    runtime_tsx = (REPO_ROOT / "desktop" / "src" / "sections" / "RuntimeSection.tsx").read_text(
        encoding="utf-8"
    )
    assert re.search(r"\br\.timestamp\b|\brt\.timestamp_utc\b", runtime_tsx), (
        "RuntimeSection.tsx reads r.created_at instead of real /api/v1/runtime/history field r.timestamp / rt.timestamp_utc"
    )


def test_benchmark_v3_artifacts_differential_consistency():
    """Verify docs/validation/artifacts_v3/benchmark_v3.json and BENCHMARK_V3.md match exactly."""
    json_path = REPO_ROOT / "docs" / "validation" / "artifacts_v3" / "benchmark_v3.json"
    md_path = REPO_ROOT / "docs" / "validation" / "BENCHMARK_V3.md"
    assert json_path.is_file() and md_path.is_file()

    bench = json.loads(json_path.read_text(encoding="utf-8"))
    md = md_path.read_text(encoding="utf-8")
    cohorts = bench["cohorts"]

    c1 = cohorts["cohort_1_controlled_ground_truth"]
    c2 = cohorts["cohort_2_independent_oss"]
    c3 = cohorts["cohort_3_unverified_intent"]

    assert c2["classification_metrics"] is None
    assert c3["classification_metrics"] is None

    cm = c1["classification_metrics"]
    cases = cm["cases"]
    tp = sum(1 for c in cases if c["expected_positive"] and c["predicted_positive"])
    fp = sum(1 for c in cases if not c["expected_positive"] and c["predicted_positive"])
    fn = sum(1 for c in cases if c["expected_positive"] and not c["predicted_positive"])
    tn = sum(1 for c in cases if not c["expected_positive"] and not c["predicted_positive"])
    assert (tp, fp, fn, tn) == (cm["tp"], cm["fp"], cm["fn"], cm["tn"])
    assert f"TP={tp} FP={fp} FN={fn} P={cm['precision']:.2f} R={cm['recall']:.2f}" in md

    ui2 = c2["unsupported_inconclusive_rates"]
    assert sum(r["verdicts_total"] for r in c2["repositories"]) == ui2["total_items"]
    assert sum(r["equivalent_proofs"] for r in c2["repositories"]) == c2["equivalent_proof_count"]
    assert sum(r["confirmed_regression"] for r in c2["repositories"]) == 0
    assert sum(r["unknown_unsupported"] for r in c2["repositories"]) == (
        ui2["unsupported_count"] + ui2["inconclusive_unknown_count"]
    )
    for r in c2["repositories"]:
        assert f"`{r['repo']}`" in md
        assert f"{r['runtime_s']:.2f}" in md

    ui3 = c3["unsupported_inconclusive_rates"]
    assert sum(r["verdicts_total"] for r in c3["repositories"]) == ui3["total_items"]
    assert sum(r["classification_counts"]["unknown_unsupported"] for r in c3["repositories"]) == (
        ui3["unsupported_count"] + ui3["inconclusive_unknown_count"]
    )
    assert sum(r["intent_assessment_counts"].get("INCONCLUSIVE", 0) for r in c3["repositories"]) == (
        c3["unverified_intent_outcomes"]["INCONCLUSIVE"]
    )
    for r in c3["repositories"]:
        assert f"`{r['repo']}`" in md
        assert f"{r['runtime_s']:.2f}" in md


def test_benchmark_cohort_tracker_pause_resume_smoke(tmp_path):
    """Regression: run_cohort_2/3 must use existing _CohortTracker methods without AttributeError."""
    bench_path = REPO_ROOT / "benchmarks" / "run_benchmark.py"
    spec = importlib.util.spec_from_file_location("tracelens_run_benchmark_probe", bench_path)
    assert spec is not None and spec.loader is not None
    rb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rb)

    repos = rb._create_local_oss_fallback_repos(tmp_path / "oss")
    click_only = [r for r in repos if r["name"] == "click"]
    res = rb.run_cohort_2(click_only, "local_fallback", tmp_path)
    assert len(res["repositories"]) == 1
    assert res["repositories"][0]["name"] == "click"
