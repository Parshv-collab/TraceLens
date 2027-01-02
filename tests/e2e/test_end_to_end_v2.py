"""Comprehensive end-to-end tests for Milestone M4 (Central Integration & CLI)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import zlib

import pytest

import tracelens
from tracelens import (
    INVESTIGATION_SCHEMA_VERSION,
    PLATFORM_VERSION,
    SCHEMA_VERSION,
    run_investigation,
)
from tracelens.cli import main as cli_main
from tracelens.contracts import InvestigationResult, MutantStatus, VerdictStatus
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.runtime.history import save_run
from tracelens.runtime.tracer import run_traced
from tracelens.security import ExecutionPolicy
from tracelens.source.discovery import discover_project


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


def _extract_pdf_text_bytes(pdf_bytes: bytes) -> str:
    chunks: list[str] = []
    for m in re.finditer(rb"stream\r?\n", pdf_bytes):
        tail = pdf_bytes[m.end() :]
        try:
            decompressed = zlib.decompressobj().decompress(tail).decode("latin-1", errors="replace")
            chunks.append(decompressed)
        except zlib.error:
            end = tail.find(b"endstream")
            if end != -1:
                chunks.append(tail[:end].decode("latin-1", errors="replace"))
    text_tokens = re.findall(r"\(((?:\\.|[^\\()])*)\)", "\n".join(chunks))
    cleaned = [t.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\") for t in text_tokens]
    return " ".join(cleaned)


def _build_synthetic_multi_module_repo(repo: pathlib.Path) -> tuple[str, str, str, str]:
    """Create a multi-module git repo containing scenarios (a)-(f)."""
    _init_git_repo(repo)
    (repo / "pkg").mkdir()
    (repo / "tests").mkdir()
    (repo / "pkg" / "__init__.py").write_text("", encoding="utf-8")

    # c1: Initial clean baseline
    (repo / "pkg" / "pricing.py").write_text(
        "def tier_discount(tier, vip):\n"
        "    if vip:\n"
        "        return 20\n"
        "    if tier >= 2:\n"
        "        return 10\n"
        "    return 0\n"
        "\n"
        "def shipping_fee(total):\n"
        "    if total >= 50:\n"
        "        return 0\n"
        "    return 10\n"
        "\n"
        "def promo_bonus(pts):\n"
        "    if pts >= 20:\n"
        "        return 5\n"
        "    return 0\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "loyalty.py").write_text(
        "def loyalty_rate(points):\n"
        "    if points >= 100:\n"
        "        return 2\n"
        "    return 1\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "legacy.py").write_text(
        "def legacy_cap(x):\n"
        "    if x >= 5:\n"
        "        return 10\n"
        "    return x\n",
        encoding="utf-8",
    )
    (repo / "app_entry.py").write_text(
        "from pkg.pricing import promo_bonus, shipping_fee, tier_discount\n"
        "\n"
        "def main():\n"
        "    d = tier_discount(2, False)\n"
        "    p = promo_bonus(30)\n"
        "    fee = shipping_fee(50)\n"
        "    if fee != 0:\n"
        "        raise RuntimeError(f'Unexpected shipping fee {fee}')\n"
        "    return d + p + fee\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    print(main())\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_pkg.py").write_text(
        "from pkg.pricing import promo_bonus, shipping_fee, tier_discount\n"
        "from pkg.loyalty import loyalty_rate\n"
        "\n"
        "def test_tier():\n"
        "    assert tier_discount(2, False) == 10\n"
        "    assert tier_discount(1, False) == 0\n"
        "\n"
        "def test_shipping_non_boundary():\n"
        "    assert shipping_fee(20) == 10\n"
        "    assert shipping_fee(80) == 0\n"
        "\n"
        "def test_promo():\n"
        "    assert promo_bonus(20) == 5\n"
        "    assert promo_bonus(19) == 0\n"
        "\n"
        "def test_loyalty_non_boundary():\n"
        "    assert loyalty_rate(50) == 1\n"
        "    assert loyalty_rate(150) == 2\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "c1: initial baseline")

    # Record baseline runtime run-0001 on c1 before regression
    cs1 = discover_project(str(repo))
    rec1 = run_traced(str(repo), entry="app_entry.py", fingerprint=cs1.fingerprint)
    assert rec1.exit_status == 0
    save_run(str(repo), cs1, rec1)

    # c2: (a) Equivalent refactor on tier_discount
    (repo / "pkg" / "pricing.py").write_text(
        "def tier_discount(tier, vip):\n"
        "    res = 0\n"
        "    if vip:\n"
        "        res = 20\n"
        "    elif tier >= 2:\n"
        "        res = 10\n"
        "    return res\n"
        "\n"
        "def shipping_fee(total):\n"
        "    if total >= 50:\n"
        "        return 0\n"
        "    return 10\n"
        "\n"
        "def promo_bonus(pts):\n"
        "    if pts >= 20:\n"
        "        return 5\n"
        "    return 0\n",
        encoding="utf-8",
    )
    c2 = _git_commit(repo, "c2: equivalent refactor of tier_discount")

    # c3: (b) Regression in shipping_fee (>= -> >), (c) Intentional tested change in promo_bonus (>=20 -> >=30),
    #     (d) Unresolved behavioural difference in legacy_cap (>=5 -> >5), (e) loyalty_rate touched for diff-scoped mutation
    (repo / "pkg" / "pricing.py").write_text(
        "def tier_discount(tier, vip):\n"
        "    res = 0\n"
        "    if vip:\n"
        "        res = 20\n"
        "    elif tier >= 2:\n"
        "        res = 10\n"
        "    return res\n"
        "\n"
        "def shipping_fee(total):\n"
        "    if total > 50:\n"
        "        return 0\n"
        "    return 10\n"
        "\n"
        "def promo_bonus(pts):\n"
        "    if pts >= 30:\n"
        "        return 5\n"
        "    return 0\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "legacy.py").write_text(
        "def legacy_cap(x):\n"
        "    if x > 5:\n"
        "        return 10\n"
        "    return x\n",
        encoding="utf-8",
    )
    (repo / "pkg" / "loyalty.py").write_text(
        "def loyalty_rate(points):\n"
        "    # threshold check\n"
        "    if points >= 100:\n"
        "        return 2\n"
        "    return 1\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_pkg.py").write_text(
        "from pkg.pricing import promo_bonus, shipping_fee, tier_discount\n"
        "from pkg.loyalty import loyalty_rate\n"
        "\n"
        "def test_tier():\n"
        "    assert tier_discount(2, False) == 10\n"
        "    assert tier_discount(1, False) == 0\n"
        "\n"
        "def test_shipping_non_boundary():\n"
        "    assert shipping_fee(20) == 10\n"
        "    assert shipping_fee(80) == 0\n"
        "\n"
        "def test_promo():\n"
        "    assert promo_bonus(30) == 5\n"
        "    assert promo_bonus(29) == 0\n"
        "\n"
        "def test_loyalty_non_boundary():\n"
        "    assert loyalty_rate(50) == 1\n"
        "    assert loyalty_rate(150) == 2\n",
        encoding="utf-8",
    )
    c3 = _git_commit(repo, "c3: shipping regression, intentional promo update, legacy change")

    # c4: Subsequent harmless commit so bisect must isolate c3
    (repo / "pkg" / "pricing.py").write_text(
        "def tier_discount(tier, vip):\n"
        "    res = 0\n"
        "    if vip:\n"
        "        res = 20\n"
        "    elif tier >= 2:\n"
        "        res = 10\n"
        "    return res\n"
        "\n"
        "def shipping_fee(total):\n"
        "    # standard threshold\n"
        "    if total > 50:\n"
        "        return 0\n"
        "    return 10\n"
        "\n"
        "def promo_bonus(pts):\n"
        "    if pts >= 30:\n"
        "        return 5\n"
        "    return 0\n",
        encoding="utf-8",
    )
    c4 = _git_commit(repo, "c4: add comment in pricing")

    return c1, c2, c3, c4


@pytest.mark.smoke
def test_package_exports():
    assert PLATFORM_VERSION == "0.1.0"
    assert SCHEMA_VERSION == "1.0.0"
    assert INVESTIGATION_SCHEMA_VERSION == "2.0.0"
    assert tracelens.run_investigation is run_investigation


@pytest.mark.release
def test_end_to_end_investigation_all_six_departments_and_reports(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    c1, _c2, c3, c4 = _build_synthetic_multi_module_repo(repo)

    inv = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c4,
        src=".",
        tests_dir="tests",
        entry="app_entry.py",
        run_runtime=True,
        run_mutation=True,
        synth_tests=True,
        max_commits=20,
        bisect_on_regression=True,
    )
    assert isinstance(inv, InvestigationResult)
    assert inv.schema_version == INVESTIGATION_SCHEMA_VERSION
    assert inv.investigation_id.startswith("INV-")
    assert inv.report_sha256 == inv.correlated_report.report_sha256

    # Dept A: impact analysis & graph
    assert "pkg.pricing:shipping_fee" in inv.impact_analysis["directly_changed_symbols"]
    assert "app_entry:main" in inv.impact_analysis["affected_symbols"]
    assert "tests/test_pkg.py" in inv.impact_analysis["affected_tests"]

    # Dept C: runtime comparison caught the regression in app_entry.py -> shipping_fee(50)
    assert inv.runtime_comparison is not None
    assert "Potential regression" in inv.runtime_comparison["labels"]
    assert len(inv.runtime_records) == 2

    # Dept E: multi-commit history + bisect isolates c3 for shipping_fee
    bisect_res = inv.history_summary["bisect_results"]
    assert any(br["function_name"] == "shipping_fee" and br["first_bad_commit"] == c3 for br in bisect_res)
    assert inv.history_summary["evolution_timelines"]

    # Dept D + Synthesis: surviving mutant on loyalty_rate + synthesized killer test
    assert any(
        mr.site.file == "pkg/loyalty.py" and mr.status == MutantStatus.SURVIVED
        for mr in inv.mutation_results
    )
    assert any(
        t["file"] == "pkg/loyalty.py"
        and t["function_name"] == "loyalty_rate"
        and t["witness"] == {"points": 100}
        and t["verified_passes_original"] is True
        and t["verified_kills_mutant"] is True
        for t in inv.synthesized_tests
    )

    # Strict non-conflation classifications
    cats = inv.classification_summary["categories"]
    eq_syms = {item["symbol"] for item in cats["equivalent_refactor"]}
    reg_syms = {item["symbol"] for item in cats["confirmed_regression"]}
    int_syms = {item["symbol"] for item in cats["intentional_change"]}
    unres_syms = {item["symbol"] for item in cats["unresolved_behavioural_difference"]}

    assert "tier_discount" in eq_syms
    assert "shipping_fee" in reg_syms
    assert "promo_bonus" in int_syms
    assert "legacy_cap" in unres_syms
    # Verify non-conflation: unresolved_behavioural_difference != confirmed_regression, intentional != regression
    assert "legacy_cap" not in reg_syms
    assert "promo_bonus" not in reg_syms
    assert cats["test_gap"]

    # JSON roundtrip
    inv_dict = inv.to_dict()
    assert json.loads(json.dumps(inv_dict))["investigation_id"] == inv.investigation_id

    # SARIF 2.1.0
    sarif = render_sarif(inv.correlated_report, investigation=inv)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["invocations"][0]["properties"]["reportSha256"] == inv.report_sha256

    # Interactive HTML
    html_out = render_html_report(inv.correlated_report, investigation=inv)
    assert "TraceLens — Behavioural Time-Machine Report" in html_out
    assert "Evidence Provenance Graph" in html_out
    assert "Investigation Timeline" in html_out
    assert "Auto-Synthesized Verification Tests" in html_out
    assert "loyalty_rate" in html_out

    # Extractable PDF via fpdf2
    pdf_path = tmp_path / "e2e_report.pdf"
    render_pdf_report(inv.correlated_report, str(pdf_path), investigation=inv)
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    extracted = _extract_pdf_text_bytes(pdf_bytes)
    assert "Provenance Manifest" in extracted
    assert "Executive Summary" in extracted
    assert "Investigation Timeline" in extracted
    assert "Auto-Synthesized Verification Tests" in extracted


@pytest.mark.smoke
def test_ast_only_default_never_executes_target_and_readonly_fallback(tmp_path):
    repo = tmp_path / "ast_only_repo"
    repo.mkdir()
    _init_git_repo(repo)

    sentinel_entry = tmp_path / "executed_entry.txt"
    sentinel_test = tmp_path / "executed_test.txt"

    (repo / "mod.py").write_text("def gate(x):\n    return x >= 10\n", encoding="utf-8")
    (repo / "main.py").write_text(
        f"import pathlib\npathlib.Path({str(sentinel_entry)!r}).write_text('RAN')\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_mod.py").write_text(
        f"import pathlib\npathlib.Path({str(sentinel_test)!r}).write_text('RAN')\n"
        "def test_ok():\n    assert True\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "v1")

    (repo / "mod.py").write_text("def gate(x):\n    return x > 10\n", encoding="utf-8")
    c2 = _git_commit(repo, "v2")

    # Default AST-only mode must NEVER execute main.py or tests/test_mod.py
    inv = run_investigation(str(repo), base_rev=c1, head_rev=c2, entry="main.py")
    assert not sentinel_entry.exists()
    assert not sentinel_test.exists()
    assert inv.runtime_records == ()
    assert inv.mutation_results == ()
    # Without corroboration, behavioural difference must be unresolved (NEVER assumed bug!)
    cats = inv.classification_summary["categories"]
    assert any(item["symbol"] == "gate" for item in cats["unresolved_behavioural_difference"])
    assert cats["confirmed_regression"] == []

    # ExecutionPolicy(allow_execution=False) rejects opt-in execution
    with pytest.raises(ValueError, match="ExecutionPolicy"):
        run_investigation(
            str(repo),
            base_rev=c1,
            head_rev=c2,
            run_runtime=True,
            entry="main.py",
            policy=ExecutionPolicy(allow_execution=False),
        )

    # Path traversal and git ref injection rejected
    with pytest.raises(ValueError, match="escapes project root"):
        run_investigation(str(repo), src="../outside")
    with pytest.raises(ValueError, match="escapes project root"):
        run_investigation(str(repo), tests_dir="../outside")
    with pytest.raises(ValueError, match="escapes project root"):
        run_investigation(str(repo), entry="../outside.py")
    with pytest.raises(ValueError, match="Invalid git ref"):
        run_investigation(str(repo), base_rev="--upload-pack=evil")

    # Read-only directory fallback: chmod 0o555 on repo root must still succeed even with run_runtime=True
    ro_repo = tmp_path / "ro_repo"
    ro_repo.mkdir()
    (ro_repo / "main.py").write_text("def f(x):\n    return x + 1\nprint(f(2))\n", encoding="utf-8")
    os.chmod(ro_repo, 0o555)
    try:
        inv_ro = run_investigation(str(ro_repo), entry="main.py", run_runtime=True)
        assert len(inv_ro.runtime_records) == 1
        assert inv_ro.runtime_records[0].exit_status == 0
        assert not (ro_repo / ".tracelens").exists()
    finally:
        os.chmod(ro_repo, 0o755)


def test_failing_baseline_test_suite_handled_gracefully_as_confirmed_regression(tmp_path):
    repo = tmp_path / "failing_test_repo"
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "rules.py").write_text("def check(x):\n    return x >= 10\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_rules.py").write_text(
        "from rules import check\n"
        "def test_boundary():\n"
        "    assert check(10) is True\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "v1")

    (repo / "rules.py").write_text("def check(x):\n    return x > 10\n", encoding="utf-8")
    c2 = _git_commit(repo, "v2 regression")

    inv = run_investigation(str(repo), base_rev=c1, head_rev=c2, run_mutation=True)
    assert inv.mutation_summary.get("baseline_tests_failed") is True
    reg_syms = {item["symbol"] for item in inv.classification_summary["categories"]["confirmed_regression"]}
    assert "check" in reg_syms


@pytest.mark.release
def test_cli_investigate_and_all_subcommands_end_to_end(tmp_path, capsys):
    repo = tmp_path / "cli_repo"
    repo.mkdir()
    c1, _c2, _c3, c4 = _build_synthetic_multi_module_repo(repo)

    out_dir = tmp_path / "exports"
    html_p = out_dir / "report.html"
    pdf_p = out_dir / "report.pdf"
    sarif_p = out_dir / "report.sarif"
    json_p = out_dir / "investigation.json"

    rc = cli_main(
        [
            "investigate",
            str(repo),
            "--base",
            c1,
            "--head",
            c4,
            "--src",
            ".",
            "--tests",
            "tests",
            "--entry",
            "app_entry.py",
            "--run-runtime",
            "--run-mutation",
            "--synth-tests",
            "--bisect",
            "--max-commits",
            "10",
            "--html",
            str(html_p),
            "--pdf",
            str(pdf_p),
            "--sarif",
            str(sarif_p),
            "--out-json",
            str(json_p),
            "--json",
        ]
    )
    assert rc == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    assert stdout_payload["schema_version"] == INVESTIGATION_SCHEMA_VERSION
    assert json.loads(json_p.read_text(encoding="utf-8"))["investigation_id"] == stdout_payload["investigation_id"]
    assert "Evidence Provenance Graph" in html_p.read_text(encoding="utf-8")
    assert pdf_p.read_bytes().startswith(b"%PDF-")
    assert json.loads(sarif_p.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # Also invoke via subprocess `python -m tracelens`
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "tracelens",
            "investigate",
            str(repo),
            "--base",
            c1,
            "--head",
            c4,
            "--read-only",
            "--json",
        ],
        cwd=str(pathlib.Path(__file__).resolve().parents[2]),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[2] / "src")},
        check=False,
    )
    assert proc.returncode == 0
    sub_payload = json.loads(proc.stdout)
    assert sub_payload["schema_version"] == INVESTIGATION_SCHEMA_VERSION

    # Verify all 11 CLI subcommands remain registered and invalid syntax returns exit code 2
    for sub in (
        "check-expr",
        "record",
        "compare",
        "history",
        "mutate",
        "synth-tests",
        "mine-domains",
        "verify-refactor",
        "bisect",
        "history-diff",
        "investigate",
    ):
        with pytest.raises(SystemExit) as exc_info:
            cli_main([sub, "--help"])
        assert exc_info.value.code == 0

    assert cli_main(["investigate", str(repo), "--base=--upload-pack=evil"]) == 2


def test_realworld_lab_orderflow_readonly_investigation(tmp_path):
    lab = "/home/parshv-chandaria/Documents/TraceLens-RealWorld-Lab"
    if not os.path.isdir(lab):
        pytest.skip("TraceLens-RealWorld-Lab not present")

    had_tracelens_dir = os.path.exists(os.path.join(lab, ".tracelens"))
    git_before = subprocess.run(
        ["git", "-C", lab, "status", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout

    inv = run_investigation(
        lab,
        base_rev="7d311d0",
        head_rev="c727cc5",
        src="src",
        tests_dir="tests",
        max_commits=20,
        bisect_on_regression=True,
        read_only=True,
    )

    git_after = subprocess.run(
        ["git", "-C", lab, "status", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert git_after == git_before
    if not had_tracelens_dir:
        assert not os.path.exists(os.path.join(lab, ".tracelens"))

    # Structural changes & impact on OrderFlow pricing.py -> OrderService.place_order
    assert "src/orderflow/pricing.py" in inv.impact_analysis["changed_files"]
    assert "orderflow.service:OrderService.place_order" in inv.impact_analysis["affected_symbols"]
    assert "tests/test_pricing.py" in inv.impact_analysis["affected_tests"]

    # Semantic diffs & witnesses
    assert any(
        v.status == VerdictStatus.DIFFERENT and v.verified_witness == {"total_cents": 5000, "is_vip": False}
        for v in inv.semantic_verdicts
    )

    # History timelines & bisect
    assert inv.history_summary["commit_diff"]["commit_classification"] == "behavioural_change_verified"
    assert any(
        br["function_name"] == "is_free_shipping_eligible"
        and br["first_bad_commit"]
        and br["first_bad_commit"].startswith("cc0e8a4")
        for br in inv.history_summary["bisect_results"]
    )
    assert any(
        tl["symbol"] == "bulk_bonus_points" for tl in inv.history_summary["evolution_timelines"]
    )

    # CLI read-only investigate exporting artifacts into tmp_path
    out_html = tmp_path / "orderflow.html"
    out_pdf = tmp_path / "orderflow.pdf"
    out_sarif = tmp_path / "orderflow.sarif"
    out_json = tmp_path / "orderflow.json"
    rc = cli_main(
        [
            "investigate",
            lab,
            "--base",
            "7d311d0",
            "--head",
            "c727cc5",
            "--src",
            "src",
            "--read-only",
            "--bisect",
            "--html",
            str(out_html),
            "--pdf",
            str(out_pdf),
            "--sarif",
            str(out_sarif),
            "--out-json",
            str(out_json),
        ]
    )
    assert rc == 0
    assert out_html.is_file()
    assert out_pdf.read_bytes().startswith(b"%PDF-")
    assert json.loads(out_sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert json.loads(out_json.read_text(encoding="utf-8"))["investigation_id"] == inv.investigation_id
