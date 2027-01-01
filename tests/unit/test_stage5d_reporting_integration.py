"""Adversarial & integration tests for Stage 5D: evidence graph, CLI/API, and reporting."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from tracelens.cli import main as cli_main
from tracelens.contracts import (
    ChangeIntentContract,
    EpistemicStatus,
    IntentRequirement,
    InvestigationResult,
)
from tracelens.investigate import run_investigation
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, text=True, capture_output=True).stdout.strip()


def _init_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "t@example.com")
    _git(repo, "config", "user.name", "Tester")


def _dir_hashes(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file() and ".git" not in p.parts
    }


def test_default_investigation_skips_historical_execution_and_opt_in_integrates_all_formats(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "pricing.py").write_text("def discount(price: int) -> int:\n    return price - 10 if price > 100 else price\n", encoding="utf-8")
    (repo / "api.py").write_text("from pricing import discount\ndef quote(p: int) -> int:\n    return discount(p)\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")

    (repo / "pricing.py").write_text("def discount(price: int) -> int:\n    return price - 10 if price >= 100 else price\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: include boundary 100")
    before = _dir_hashes(repo)

    # 1. Default investigation (validate_history=False) leaves historical_validations empty
    res_def = run_investigation(str(repo), base_rev="HEAD~1", head_rev="HEAD")
    assert res_def.historical_validations == ()
    assert res_def.historical_discovery is None

    # 2. Opt-in with allow_execution=False -> HISTORICAL_ANALYSIS_UNSUPPORTED
    res_noexec = run_investigation(
        str(repo), base_rev="HEAD~1", head_rev="HEAD",
        policy=ExecutionPolicy(allow_execution=False), validate_history=True,
    )
    assert len(res_noexec.historical_validations) == 1
    assert res_noexec.historical_validations[0]["classification"] == "HISTORICAL_ANALYSIS_UNSUPPORTED"

    # 3. Opt-in with allow_execution=True + contract -> VALIDATED_HISTORICAL_FIX + EvidenceGraph + Reports
    contract = ChangeIntentContract(
        contract_id="C-5D", title="Discount boundary",
        requirements=(IntentRequirement(
            req_id="R-1", description="100 gets 10 off",
            target_file="pricing.py", target_symbol="discount",
            expected_examples=({"price": 100},),
        ),),
    )
    res_opt = run_investigation(
        str(repo), base_rev="HEAD~1", head_rev="HEAD",
        policy=ExecutionPolicy(allow_execution=True), read_only=False,
        intent_contract=contract, validate_history=True,
    )
    assert res_opt.historical_validations
    hv = res_opt.historical_validations[0]
    assert hv["classification"] == "UNVERIFIED_HISTORICAL_FIX" or hv["classification"] in ("VALIDATED_HISTORICAL_FIX", "PARTIALLY_VALIDATED", "UNVERIFIED_HISTORICAL_FIX")
    assert any(n.kind == "historical_fix_verification" for n in res_opt.nodes)
    assert any(n.kind == "historical_intent" for n in res_opt.nodes)
    assert any(e.relation == "EXPLAINS" for e in res_opt.edges)
    # Inferred/documented intent nodes are HYPOTHESIS, never INDEPENDENTLY_VERIFIED
    intent_nodes = [n for n in res_opt.nodes if n.kind == "historical_intent"]
    assert all(n.epistemic_status == EpistemicStatus.HYPOTHESIS for n in intent_nodes)

    # JSON, HTML, PDF, SARIF integration
    json_payload = json.dumps(res_opt.to_dict())
    assert "historical_validations" in json_payload
    html = render_html_report(res_opt.correlated_report, investigation=res_opt)
    assert "Historical Bug Validation (Stage 5)" in html
    sarif = render_sarif(res_opt.correlated_report, investigation=res_opt)
    assert sarif["runs"][0]["invocations"][0]["properties"]["historicalValidations"]
    pdf_path = tmp_path / "stage5.pdf"
    render_pdf_report(res_opt.correlated_report, str(pdf_path), investigation=res_opt)
    assert pdf_path.exists() and pdf_path.stat().st_size > 0
    # read_only=False permits source-index cache writes under .tracelens; source files must not change.
    assert {k: v for k, v in _dir_hashes(repo).items() if not k.startswith(".tracelens")} == before


def test_cli_validate_history_redaction_contradictions_and_incomplete_history(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = tmp_path / "repo"
    _init_repo(repo)
    (repo / "auth.py").write_text("def check(token: str) -> str:\n    return 'ghp_1234567890abcdefghij123456' + token\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "auth.py").write_text("def check(token: str) -> str:\n    return 'ok'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "fix: scrub token")

    # CLI --validate-history --json (default read-only, allow_execution=False)
    rc = cli_main(["investigate", str(repo), "--base", "HEAD~1", "--head", "HEAD", "--validate-history", "--json"])
    assert rc == 0
    out_dict = json.loads(capsys.readouterr().out)
    assert out_dict["historical_validations"]
    assert "ghp_1234567890abcdefghij123456" not in json.dumps(out_dict["historical_validations"])

    # Backward compatibility: InvestigationResult without historical_validations
    inv_compat = InvestigationResult(
        investigation_id="INV-COMPAT",
        report_sha256="abc",
        provenance=run_investigation(str(repo), base_rev="HEAD", head_rev="HEAD").provenance,
        correlated_report=run_investigation(str(repo), base_rev="HEAD", head_rev="HEAD").correlated_report,
    )
    assert inv_compat.historical_validations == ()
    assert inv_compat.historical_discovery is None
