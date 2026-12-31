"""Acceptance tests for Stage 4 Batch 4C: independent reproducer verification and reporting."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tracelens.contracts import DomainAssumption, InputOrigin, ReplayOutcome, SemanticVerdict, VerdictStatus
from tracelens.investigate import run_investigation
from tracelens.investigation.reproducer import build_cross_boundary_reproducers
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.sandbox import OsSandbox, SandboxResult
from tracelens.security import ExecutionPolicy
from tracelens.synthesis.repro_verifier import verify_reproducer


def _make_verdict(*, contract_violated: bool | None) -> SemanticVerdict:
    return SemanticVerdict(
        expr_old="def calc(x): return x + 1",
        expr_new="def calc(x): return x + 2",
        status=VerdictStatus.DIFFERENT,
        reason="Diverged on x=5",
        assumptions=DomainAssumption(),
        verified_witness={"x": 5},
        replay_outcome=ReplayOutcome(inputs={"x": 5}, old_value_repr="6", new_value_repr="7", diverged=True),
        input_origin=InputOrigin.EXPLICIT_CONTRACT if contract_violated else InputOrigin.STATISTICALLY_INFERRED,
        contract_violated=contract_violated,
    )


def test_repro_behavioural_difference_without_contract_violation_and_with_violation() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def calc(x: int) -> int:\n    return x + 1\n"
    new_src = "def calc(x: int) -> int:\n    return x + 2\n"

    reps_no_contract = build_cross_boundary_reproducers(
        semantic_verdicts=[_make_verdict(contract_violated=False)],
        impact_analysis={}, allow_execution=True, sandbox=sb,
        semantic_metadata=[{"symbol": "calc", "file": "module.py"}],
        source_pairs={"module.py": (old_src, new_src)},
    )
    ver_diff = reps_no_contract[0]["verification"]
    assert ver_diff["executed"] is True
    assert ver_diff["demonstrated_difference"] is True
    assert ver_diff["demonstrated_contract_violation"] is False
    assert ver_diff["verified_regression"] is False

    reps_contract = build_cross_boundary_reproducers(
        semantic_verdicts=[_make_verdict(contract_violated=True)],
        impact_analysis={}, allow_execution=True, sandbox=sb,
        semantic_metadata=[{"symbol": "calc", "file": "module.py"}],
        source_pairs={"module.py": (old_src, new_src)},
    )
    ver_reg = reps_contract[0]["verification"]
    assert ver_reg["executed"] is True
    assert ver_reg["demonstrated_difference"] is True
    assert ver_reg["demonstrated_contract_violation"] is True
    assert ver_reg["verified_regression"] is True


def test_repro_old_fail_new_pass_still_demonstrates_difference() -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_src = "def safe_div(x: int) -> float:\n    return 10 / x\n"
    new_src = "def safe_div(x: int) -> float:\n    return 0.0 if x == 0 else 10 / x\n"
    res = verify_reproducer(
        {"file": "m.py", "function": "safe_div", "verified_witness": {"x": 0}},
        old_source=old_src, new_source=new_src, allow_execution=True, sandbox=sb, contract_violated=False,
    )
    assert res.executed is True
    assert res.demonstrated_difference is True
    assert res.verified_regression is False


def test_repro_execution_disabled_failure_and_timeout() -> None:
    item = {"file": "m.py", "function": "f", "verified_witness": {"x": 1}}
    disabled = verify_reproducer(item, old_source="def f(x): return x", new_source="def f(x): return x+1", allow_execution=False)
    assert disabled.executed is False
    assert "allow_execution=False" in disabled.detail

    sb = OsSandbox()
    if sb.is_available():
        broken = verify_reproducer(item, old_source="def f(x) broken syntax", new_source="def f(x): return x", allow_execution=True, sandbox=sb)
        assert broken.executed is False

    class _TimeoutSandbox(OsSandbox):
        def is_available(self) -> bool:
            return True

        def run_python_script(self, *args, **kwargs) -> SandboxResult:
            return SandboxResult(returncode=124, stdout="", stderr="timed out")

    timed = verify_reproducer(item, old_source="def f(x): return x", new_source="def f(x): return x+1", allow_execution=True, sandbox=_TimeoutSandbox())
    assert timed.executed is False
    assert "timed out" in timed.detail


def test_zero_test_repo_investigation_and_reporting_integration(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    mod = repo / "pricing.py"
    mod.write_text("def discount(price: int) -> int:\n    return price - 10 if price >= 100 else price\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    mod.write_text("def discount(price: int) -> int:\n    return price - 5 if price > 100 else price\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "change boundary"], cwd=repo, check=True, capture_output=True)

    policy = ExecutionPolicy(allow_execution=True)
    result = run_investigation(str(repo), base_rev="HEAD~1", head_rev="HEAD", policy=policy)
    assert result.reproducers
    ver = result.reproducers[0]["verification"]
    assert ver["executed"] is True
    assert ver["demonstrated_difference"] is True

    html = render_html_report(result.correlated_report, investigation=result)
    assert "Reproducers &amp; Independent Verification" in html
    sarif = render_sarif(result.correlated_report, investigation=result)
    assert sarif["runs"][0]["invocations"][0]["properties"]["reproducerVerifications"]
    pdf_path = tmp_path / "report.pdf"
    render_pdf_report(result.correlated_report, str(pdf_path), investigation=result)
    assert pdf_path.exists() and pdf_path.stat().st_size > 0
