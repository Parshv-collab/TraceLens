"""Functional CLI-vs-Desktop GUI parity tests across all 18 TraceLens operations."""

from __future__ import annotations

import http.client
import json
import os
import pathlib
import subprocess
import sys

import pytest

from tracelens import service as svc
from tracelens.cli import main as cli_main

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]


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


def _http_post(host: str, port: int, path: str, token: str, payload: dict) -> tuple[int, dict]:
    conn = http.client.HTTPConnection(host, port, timeout=60)
    try:
        conn.request(
            "POST",
            path,
            body=json.dumps(payload).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        data = resp.read().decode("utf-8")
        return resp.status, json.loads(data) if data else {}
    finally:
        conn.close()


class _ServeProcess:
    def __init__(self, db_path: pathlib.Path):
        self.db_path = db_path
        self.proc: subprocess.Popen[str] | None = None
        self.handshake: dict = {}

    def __enter__(self) -> "_ServeProcess":
        cmd = [
            sys.executable,
            "-m",
            "tracelens",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--db",
            str(self.db_path),
            "--print-handshake",
        ]
        self.proc = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            env={**os.environ, "PYTHONPATH": str(REPO_ROOT / "src"), "TRACELENS_DB_PATH": str(self.db_path)},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdout is not None
        self.handshake = json.loads(self.proc.stdout.readline())
        return self

    def __exit__(self, *args) -> None:
        if self.proc is not None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


def _build_parity_repo(tmp_path: pathlib.Path) -> tuple[pathlib.Path, str, str, str]:
    repo = tmp_path / "parity_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "tests").mkdir()

    (repo / "requirements.txt").write_text("packaging>=20.0\n", encoding="utf-8")
    (repo / "pricing.py").write_text(
        "import packaging\n\n"
        "def tier_fee(amount):\n"
        "    if amount >= 50:\n"
        "        return 0\n"
        "    return 10\n",
        encoding="utf-8",
    )
    (repo / "app_entry.py").write_text(
        "from pricing import tier_fee\n"
        "print(tier_fee(20), tier_fee(80))\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_pricing.py").write_text(
        "from pricing import tier_fee\n\n"
        "def test_non_boundary():\n"
        "    assert tier_fee(20) == 10\n"
        "    assert tier_fee(80) == 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "c1: base")

    (repo / "pricing.py").write_text(
        "import packaging\n\n"
        "def tier_fee(amount):\n"
        "    if amount >= 50:\n"
        "        return 0\n"
        "    return 10\n"
        "# comment\n",
        encoding="utf-8",
    )
    c2 = _git_commit(repo, "c2: harmless comment")

    (repo / "requirements.txt").write_text("packaging>=21.0\n", encoding="utf-8")
    (repo / "pricing.py").write_text(
        "import packaging\n\n"
        "def tier_fee(amount):\n"
        "    if amount > 50:\n"
        "        return 0\n"
        "    return 10\n",
        encoding="utf-8",
    )
    c3 = _git_commit(repo, "c3: regression at 50 + dep bump")
    return repo, c1, c2, c3


@pytest.mark.release
def test_cli_service_and_http_parity_all_18_operations(tmp_path, capsys, monkeypatch):
    repo, c1, c2, c3 = _build_parity_repo(tmp_path)
    db_path = tmp_path / "parity.db"

    with _ServeProcess(db_path) as srv:
        host, port, token = srv.handshake["host"], srv.handshake["port"], srv.handshake["token"]

        # 1. check-expr
        assert cli_main(["check-expr", "x >= 50", "x > 50", "--type", "x=int", "--json"]) == 0
        cli_expr = json.loads(capsys.readouterr().out)
        svc_expr = svc.svc_check_expr("x >= 50", "x > 50", types=("x=int",))
        st, api_expr = _http_post(
            host, port, "/api/v1/analysis/check-expr", token,
            {"expr_old": "x >= 50", "expr_new": "x > 50", "types": ["x=int"]},
        )
        assert st == 200
        assert cli_expr["status"] == svc_expr["status"] == api_expr["status"] == "DIFFERENT"
        assert cli_expr["verified_witness"] == svc_expr["verified_witness"] == api_expr["verified_witness"] == {"x": 50}

        # 2. record (CLI + HTTP + service)
        assert cli_main(["record", str(repo), "--entry", "app_entry.py"]) == 0
        capsys.readouterr()
        st, api_rec = _http_post(
            host, port, "/api/v1/runtime/record", token,
            {"project": str(repo), "entry": "app_entry.py"},
        )
        assert st == 200
        assert api_rec["runtime"]["exit_status"] == 0

        # 3. history
        assert cli_main(["history", str(repo)]) == 0
        cli_hist_lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.strip()]
        svc_hist = svc.svc_history(str(repo))
        st, api_hist = _http_post(host, port, "/api/v1/runtime/history", token, {"project": str(repo)})
        assert st == 200
        api_runs = api_hist["runs"] if isinstance(api_hist, dict) and "runs" in api_hist else api_hist
        assert len(cli_hist_lines) == len(svc_hist) == len(api_runs) == 2

        # 4. compare
        assert cli_main(["compare", str(repo), "--json"]) == 0
        cli_cmp = json.loads(capsys.readouterr().out)
        svc_cmp = svc.svc_compare(str(repo))
        st, api_cmp = _http_post(host, port, "/api/v1/runtime/compare", token, {"project": str(repo)})
        assert st == 200
        assert cli_cmp["labels"] == svc_cmp["labels"] == api_cmp["labels"]
        assert cli_cmp["sections"] == svc_cmp["sections"] == api_cmp["sections"]

        # 5. mine-domains
        assert cli_main(["mine-domains", str(repo), "--margin", "2", "--json"]) == 0
        cli_mine = json.loads(capsys.readouterr().out)
        svc_mine = svc.svc_mine_domains(str(repo), margin=2)
        st, api_mine = _http_post(
            host, port, "/api/v1/analysis/mine-domains", token, {"project": str(repo), "margin": 2}
        )
        assert st == 200
        assert cli_mine == svc_mine == api_mine

        # 6. mutate (verifies cwd-independent repo path resolution in service/server vs CLI)
        monkeypatch.chdir(repo)
        assert cli_main(["mutate", "--src", ".", "--tests", "tests", "--all", "--semantic", "--json"]) == 0
        cli_mut = json.loads(capsys.readouterr().out)
        monkeypatch.chdir(tmp_path)  # server runs outside repo cwd
        svc_mut = svc.svc_mutate(str(repo), src=".", tests="tests", use_all=True, semantic=True)
        st, api_mut = _http_post(
            host, port, "/api/v1/mutation/run", token,
            {"project": str(repo), "src": ".", "tests": "tests", "use_all": True, "semantic": True},
        )
        assert st == 200
        assert cli_mut["summary"]["assertion_killed_score"] == svc_mut["summary"]["assertion_killed_score"] == api_mut["summary"]["assertion_killed_score"]
        assert len(cli_mut["results"]) == len(svc_mut["results"]) == len(api_mut["results"])

        # 7. synth-tests
        syn_cli_out = tmp_path / "syn_cli.py"
        monkeypatch.chdir(repo)
        assert cli_main(["synth-tests", "--src", ".", "--tests", "tests", "--all", "--out", str(syn_cli_out)]) == 0
        capsys.readouterr()
        monkeypatch.chdir(tmp_path)
        svc_syn = svc.svc_synth_tests(str(repo), src=".", tests="tests", use_all=True)
        st, api_syn = _http_post(
            host, port, "/api/v1/mutation/synth-tests", token,
            {"project": str(repo), "src": ".", "tests": "tests", "use_all": True},
        )
        assert st == 200
        assert len(svc_syn["tests"]) == len(api_syn["tests"]) >= 1
        assert "assert tier_fee(" in syn_cli_out.read_text(encoding="utf-8")

        # 8. verify-refactor
        assert cli_main(["verify-refactor", str(repo), c1, c3, "--json"]) == 1
        cli_ref = json.loads(capsys.readouterr().out)
        svc_ref = svc.svc_verify_refactor(str(repo), base=c1, head=c3)
        st, api_ref = _http_post(
            host, port, "/api/v1/analysis/verify-refactor", token,
            {"repo": str(repo), "base": c1, "head": c3},
        )
        assert st == 200
        api_ref_items = api_ref["items"] if isinstance(api_ref, dict) and "items" in api_ref else api_ref
        assert cli_ref[0]["classification"] == svc_ref[0]["classification"] == api_ref_items[0]["classification"]
        assert cli_ref[0]["verdict"]["verified_witness"] == svc_ref[0]["verdict"]["verified_witness"] == api_ref_items[0]["verdict"]["verified_witness"]

        # 9. bisect
        assert cli_main(["bisect", str(repo), c1, c3, "pricing.py", "tier_fee", "--json"]) == 0
        cli_bis = json.loads(capsys.readouterr().out)
        svc_bis = svc.svc_bisect(str(repo), c1, c3, "pricing.py", "tier_fee")
        st, api_bis = _http_post(
            host, port, "/api/v1/history/bisect", token,
            {"repo": str(repo), "good_rev": c1, "bad_rev": c3, "file": "pricing.py", "func": "tier_fee"},
        )
        assert st == 200
        assert cli_bis["first_bad_commit"] == svc_bis["first_bad_commit"] == api_bis["first_bad_commit"] == c3
        assert cli_bis["verified_witness"] == svc_bis["verified_witness"] == api_bis["verified_witness"] == {"amount": 50}

        # 10. history-diff
        assert cli_main(["history-diff", str(repo), c1, c3, "--json"]) == 0
        cli_hdiff = json.loads(capsys.readouterr().out)
        svc_hdiff = svc.svc_history_diff(str(repo), c1, c3)
        st, api_hdiff = _http_post(
            host, port, "/api/v1/history/diff", token,
            {"repo": str(repo), "base": c1, "head": c3},
        )
        assert st == 200
        assert cli_hdiff["commit_classification"] == svc_hdiff["commit_classification"] == api_hdiff["commit_classification"]
        assert len(cli_hdiff["regression_candidates"]) == len(svc_hdiff["regression_candidates"]) == len(api_hdiff["regression_candidates"])

        # 11. investigate
        inv_json_p = tmp_path / "cli_inv.json"
        assert cli_main(["investigate", str(repo), "--base", c1, "--head", c3, "--read-only", "--out-json", str(inv_json_p), "--json"]) == 0
        cli_inv = json.loads(capsys.readouterr().out)
        svc_inv = svc.svc_investigate(str(repo), base=c1, head=c3, read_only=True)
        st, api_inv = _http_post(
            host, port, "/api/v1/investigations/run", token,
            {"repo": str(repo), "base": c1, "head": c3, "read_only": True},
        )
        assert st == 200
        assert cli_inv["investigation_id"] == svc_inv["investigation_id"] == api_inv["investigation_id"]
        assert cli_inv["classification_summary"] == svc_inv["classification_summary"] == api_inv["classification_summary"]
        assert len(cli_inv["nodes"]) == len(svc_inv["nodes"]) == len(api_inv["nodes"])
        assert len(cli_inv["edges"]) == len(svc_inv["edges"]) == len(api_inv["edges"])

        # 12. export-capsule
        cap_cli = tmp_path / "cli.tlcapsule.json"
        cap_svc = tmp_path / "svc.tlcapsule.json"
        cap_api = tmp_path / "api.tlcapsule.json"
        assert cli_main(["export-capsule", str(inv_json_p), "--out", str(cap_cli), "--base", c1, "--head", c3, "--json"]) == 0
        cli_cap = json.loads(capsys.readouterr().out)
        svc_cap = svc.svc_export_capsule(str(inv_json_p), str(cap_svc), base_rev=c1, head_rev=c3)
        st, api_cap = _http_post(
            host, port, "/api/v1/capsule/export", token,
            {"investigation_json_path": str(inv_json_p), "out_path": str(cap_api), "base_rev": c1, "head_rev": c3},
        )
        assert st == 200
        assert cli_cap["capsule_id"] == svc_cap["capsule_id"] == api_cap["capsule_id"]
        assert cli_cap["capsule_sha256"] == svc_cap["capsule_sha256"] == api_cap["capsule_sha256"]

        # 13. replay-capsule
        assert cli_main(["replay-capsule", str(cap_cli), "--repo", str(repo), "--json"]) == 0
        cli_rep = json.loads(capsys.readouterr().out)
        svc_rep = svc.svc_replay_capsule(str(cap_svc), authorize_exec=False, repo_root=str(repo))
        st, api_rep = _http_post(
            host, port, "/api/v1/capsule/replay", token,
            {"capsule_path": str(cap_api), "authorize_exec": False, "repo_root": str(repo)},
        )
        assert st == 200
        assert cli_rep["capsule_id"] == svc_rep["capsule_id"] == api_rep["capsule_id"]
        assert cli_rep["all_witnesses_confirmed"] == svc_rep["all_witnesses_confirmed"] == api_rep["all_witnesses_confirmed"] is True

        # 14. impact
        assert cli_main(["impact", str(repo), "--base", c1, "--head", c3, "--json"]) == 0
        cli_imp = json.loads(capsys.readouterr().out)
        svc_imp = svc.svc_impact(str(repo), base=c1, head=c3)
        st, api_imp = _http_post(
            host, port, "/api/v1/impact/analyze", token,
            {"repo": str(repo), "base": c1, "head": c3},
        )
        assert st == 200
        assert cli_imp["symbol_scores"] == svc_imp["symbol_scores"] == api_imp["symbol_scores"]

        # 15. drift
        assert cli_main(["drift", str(repo), "--baseline", "pbase", "--capture-baseline", "--json"]) == 0
        capsys.readouterr()
        assert cli_main(["drift", str(repo), "--baseline", "pbase", "--json"]) == 0
        cli_drift = json.loads(capsys.readouterr().out)
        svc_drift = svc.svc_drift(str(repo), baseline="pbase")
        st, api_drift = _http_post(
            host, port, "/api/v1/runtime/drift", token,
            {"project": str(repo), "baseline": "pbase"},
        )
        assert st == 200
        assert cli_drift == svc_drift == api_drift

        # 16. flakiness
        assert cli_main(["flakiness", str(repo), "--tests", "tests", "--static-only", "--json"]) == 0
        cli_flk = json.loads(capsys.readouterr().out)
        svc_flk = svc.svc_flakiness(str(repo), tests="tests", static_only=True)
        st, api_flk = _http_post(
            host, port, "/api/v1/mutation/flakiness", token,
            {"project": str(repo), "tests": "tests", "static_only": True},
        )
        assert st == 200
        assert cli_flk == svc_flk == api_flk

        # 17. deps
        assert cli_main(["deps", str(repo), "--base", c1, "--head", c3, "--json"]) == 0
        cli_deps = json.loads(capsys.readouterr().out)
        svc_deps = svc.svc_deps(str(repo), base=c1, head=c3)
        st, api_deps = _http_post(
            host, port, "/api/v1/dependencies/analyze", token,
            {"project": str(repo), "base": c1, "head": c3},
        )
        assert st == 200
        assert cli_deps == svc_deps == api_deps

        # 18. pr-analyze
        assert cli_main(["pr-analyze", str(repo), "--base", c1, "--head", c3, "--json"]) == 0
        cli_pr = json.loads(capsys.readouterr().out)
        svc_pr = svc.svc_pr_analyze(str(repo), base=c1, head=c3)
        st, api_pr = _http_post(
            host, port, "/api/v1/analysis/pr", token,
            {"repo": str(repo), "base": c1, "head": c3},
        )
        assert st == 200
        assert cli_pr["investigation"]["investigation_id"] == svc_pr["investigation"]["investigation_id"] == api_pr["investigation"]["investigation_id"]
        assert cli_pr["sarif"]["runs"][0]["results"] == svc_pr["sarif"]["runs"][0]["results"] == api_pr["sarif"]["runs"][0]["results"]
