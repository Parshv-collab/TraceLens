"""Tests for all 7 hackathon-differentiating capabilities."""

import json
import subprocess

from tracelens.cli import main as cli_main
from tracelens.contracts import DomainAssumption, MutantStatus, VerdictStatus
from tracelens.correlation.correlator import build_correlated_report
from tracelens.correlation.refactor import verify_refactor
from tracelens.history_intel.bisect import semantic_bisect
from tracelens.mutation.coverage import build_coverage
from tracelens.mutation.operators import find_sites
from tracelens.mutation.runner import run_mutants
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.sarif import render_sarif
from tracelens.runtime.domain_miner import mine_project_domains
from tracelens.runtime.history import save_run
from tracelens.runtime.tracer import run_traced
from tracelens.semantic.function_lift import compare_functions, lift_function
from tracelens.source.discovery import discover_project
from tracelens.synthesis.test_synth import render_test_file, synthesize_tests_from_mutations


def test_function_lifting_and_equivalence():
    f1 = (
        "def fee(amount, vip):\n"
        "    if vip:\n"
        "        return 0\n"
        "    if amount >= 100:\n"
        "        return 10\n"
        "    return 20\n"
    )
    f2 = (
        "def fee(amount, vip):\n"
        "    if vip:\n"
        "        res = 0\n"
        "    elif amount >= 100:\n"
        "        res = 10\n"
        "    else:\n"
        "        res = 20\n"
        "    return res\n"
    )
    f_bug = (
        "def fee(amount, vip):\n"
        "    if vip:\n"
        "        return 0\n"
        "    if amount > 100:\n"
        "        return 10\n"
        "    return 20\n"
    )
    lifted = lift_function(f1)
    assert lifted.params == ("amount", "vip")

    dom = DomainAssumption(var_types={"amount": "int", "vip": "bool"}, int_bounds=(95, 105))
    v_eq = compare_functions(f1, f2, assumptions=dom)
    assert v_eq.status == VerdictStatus.EQUIVALENT

    v_diff = compare_functions(f1, f_bug, assumptions=dom)
    assert v_diff.status == VerdictStatus.DIFFERENT
    assert v_diff.verified_witness == {"amount": 100, "vip": False}


def test_pytest_mutation_and_closed_loop_test_synthesis(tmp_path):
    (tmp_path / "tests").mkdir()
    mod_src = (
        "def shipping(total):\n"
        "    if total >= 50:\n"
        "        return 0\n"
        "    return 10\n"
    )
    (tmp_path / "ship.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_ship.py").write_text(
        "import pytest\n"
        "from ship import shipping\n"
        "def test_low():\n"
        "    assert shipping(20) == 10\n"
        "def test_high():\n"
        "    assert shipping(80) == 0\n",
        encoding="utf-8",
    )
    line_map, imp, dur = build_coverage(str(tmp_path), "tests", ".", runner="pytest")
    assert ("ship.py", 2) in line_map

    sites = find_sites(mod_src, None, "ship.py")
    items = [(s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ()))) for s in sites]
    results = run_mutants(
        str(tmp_path), "tests", items, {"ship.py": mod_src}, max(5.0, 3.0 * dur), jobs=1, semantic_check=True, runner="pytest"
    )
    assert any(r.status == MutantStatus.SURVIVED and r.site.kind == "cmp" for r in results)

    synth = synthesize_tests_from_mutations(str(tmp_path), {"ship.py": mod_src}, results, framework="pytest")
    assert len(synth) >= 1
    assert any(t.verified_passes_original and t.verified_kills_mutant and t.witness == {"total": 50} for t in synth)
    rendered = render_test_file(synth, framework="pytest")
    assert "assert shipping(total=50) == 0" in rendered


def test_runtime_domain_mining_and_verify_refactor(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True, capture_output=True)

    (tmp_path / "calc.py").write_text(
        "def tier(x):\n"
        "    if x >= 10:\n"
        "        return 1\n"
        "    return 0\n"
        "print(tier(5), tier(15))\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "calc.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "v1"], check=True, capture_output=True)

    # Record runtime observations so domain miner learns x is int.
    cs = discover_project(str(tmp_path))
    rec = run_traced(str(tmp_path), entry="calc.py", fingerprint=cs.fingerprint)
    save_run(str(tmp_path), cs, rec)
    mined = mine_project_domains(str(tmp_path))
    assert mined["calc.py:tier"].var_types.get("x") == "int"

    # Refactor that silently breaks x == 10.
    (tmp_path / "calc.py").write_text(
        "def tier(x):\n"
        "    if x > 10:\n"
        "        return 1\n"
        "    return 0\n"
        "print(tier(5), tier(15))\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-am", "refactor"], check=True, capture_output=True)

    ref_items = verify_refactor(str(tmp_path), "HEAD~1", "HEAD")
    assert len(ref_items) == 1
    assert ref_items[0].classification == "SILENT_BUG_DETECTED"
    assert ref_items[0].verdict.verified_witness == {"x": 10}


def test_semantic_git_bisect(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True, capture_output=True)

    f = tmp_path / "gate.py"
    commits = []
    for msg, body in (
        ("c1_good", "def allow(x):\n    return x >= 10\n"),
        ("c2_harmless", "def allow(x):\n    # comment\n    return x >= 10\n"),
        ("c3_culprit", "def allow(x):\n    return x > 10\n"),
        ("c4_later", "def allow(x):\n    # later\n    return x > 10\n"),
    ):
        f.write_text(body, encoding="utf-8")
        subprocess.run(["git", "-C", str(tmp_path), "add", "gate.py"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", msg], check=True, capture_output=True)
        sha = subprocess.run(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        commits.append(sha)

    res = semantic_bisect(str(tmp_path), commits[0], commits[3], "gate.py", "allow")
    assert res.first_bad_commit == commits[2]
    assert res.verified_witness == {"x": 10}


def test_normalized_ast_equivalence_and_deletion_regression(tmp_path):
    # Normalized AST equivalence even on unbounded int.
    f1 = "def tier(x):\n    if x >= 10:\n        return 1\n    return 0\n"
    f2 = "def tier(x):\n    res = 0\n    if x >= 10:\n        res = 1\n    return res\n"
    assert compare_functions(f1, f2).status == VerdictStatus.EQUIVALENT

    # Pure deletion of None guard must still be detected by verify_refactor.
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True, capture_output=True)
    p = tmp_path / "inv.py"
    p.write_text("def eff(base, ov):\n    if ov is None:\n        return base\n    return ov\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "inv.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "v1"], check=True, capture_output=True)
    p.write_text("def eff(base, ov):\n    return ov\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-am", "v2_del"], check=True, capture_output=True)

    items = verify_refactor(str(tmp_path), "HEAD~1", "HEAD")
    assert len(items) == 1
    assert items[0].classification == "SILENT_BUG_DETECTED"
    assert items[0].verdict.verified_witness is not None


def test_history_diff_no_false_positives_on_refactor_or_if_truthiness(tmp_path):
    from tracelens.history_intel.commits import analyze_commit_diff

    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True, capture_output=True)

    p = tmp_path / "mod.py"
    p.write_text(
        "def tier(x):\n"
        "    if x >= 10:\n"
        "        return 1\n"
        "    return 0\n"
        "def helper(envvar, flag):\n"
        "    print(flag)\n"
        "    if envvar is not None:\n"
        "        return 1\n"
        "    return 0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "mod.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "v1"], check=True, capture_output=True)

    p.write_text(
        "def tier(x):\n"
        "    res = 0\n"
        "    if x >= 10:\n"
        "        res = 1\n"
        "    return res\n"
        "def helper(envvar, flag):\n"
        "    print(flag)\n"
        "    if flag:\n"
        "        return 2\n"
        "    if envvar is not None:\n"
        "        return 1\n"
        "    return 0\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-am", "v2"], check=True, capture_output=True)

    res = analyze_commit_diff(str(tmp_path), "HEAD~1", "HEAD")
    # tier() is equivalent; helper() inserted `if flag:` and changed `envvar is not None` -> `envvar` (same on None/int)
    assert res["regression_candidates"] == []


def test_html_timemachine_and_sarif_export(tmp_path):
    (tmp_path / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    cs = discover_project(str(tmp_path))
    report = build_correlated_report(str(tmp_path), source_change=cs)
    html_out = render_html_report(
        report,
        call_edges=[(("app.py", "<module>"), ("app.py", "f"))],
    )
    assert "TraceLens — Behavioural Time-Machine Report" in html_out
    assert "<svg" in html_out
    assert report.report_sha256 in html_out

    sarif = render_sarif(report)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "TraceLens"

    # Also test CLI investigate --html --sarif
    html_file = tmp_path / "report.html"
    sarif_file = tmp_path / "report.sarif"
    rc = cli_main(["investigate", str(tmp_path), "--html", str(html_file), "--sarif", str(sarif_file)])
    assert rc == 0
    assert html_file.is_file()
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
