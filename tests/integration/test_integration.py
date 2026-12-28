"""End-to-end integration tests across Areas A, B, C, D, E, F, and CLI."""

import json
import os
import subprocess

from tracelens.cli import main as cli_main
from tracelens.contracts import EvidenceKind, MutantStatus, VerdictStatus
from tracelens.correlation.correlator import build_correlated_report
from tracelens.history_intel.commits import analyze_commit_diff
from tracelens.mutation.coverage import build_coverage
from tracelens.mutation.operators import find_sites
from tracelens.mutation.runner import compute_mutation_score, run_mutants
from tracelens.runtime.compare import compare_runs
from tracelens.runtime.history import load_runs, save_run
from tracelens.runtime.tracer import run_traced
from tracelens.source.discovery import discover_project


def test_runtime_record_compare_and_redaction(tmp_path):
    app = tmp_path / "main.py"
    app.write_text(
        "import os\n"
        "def compute(x):\n"
        "    api_key = 'sk-secretvalue1234567890'\n"
        "    y = x + 1\n"
        "    return y\n"
        "print(compute(5))\n",
        encoding="utf-8",
    )
    s1 = discover_project(str(tmp_path))
    r1 = run_traced(str(tmp_path), fingerprint=s1.fingerprint)
    save_run(str(tmp_path), s1, r1)

    app.write_text(
        "import os\n"
        "def compute(x):\n"
        "    api_key = 'sk-secretvalue1234567890'\n"
        "    y = x + 2\n"
        "    return y\n"
        "print(compute(5))\n",
        encoding="utf-8",
    )
    s2 = discover_project(str(tmp_path))
    r2 = run_traced(str(tmp_path), fingerprint=s2.fingerprint)
    save_run(str(tmp_path), s2, r2)

    runs = load_runs(str(tmp_path))
    assert len(runs) == 2
    # Secret variable 'api_key' must never appear in var_snapshots.
    for run in runs:
        for snap in run["runtime"]["var_snapshots"]:
            assert "api_key" not in snap["vars"]

    cmp_res = compare_runs(runs[0], runs[1])
    assert "Behavioural difference" in cmp_res["labels"]
    assert "Semantic change" in cmp_res["labels"]


def test_mutation_subprocess_coverage_pragma_and_scoring(tmp_path):
    (tmp_path / "tests").mkdir()
    mod_src = (
        "def discount(qty):\n"
        "    if (\n"
        "        qty >= 10\n"
        "    ):\n"
        "        return 20\n"
        "    x = (\n"
        "        qty + 1  # pragma: no mutate\n"
        "    )\n"
        "    return x\n"
    )
    (tmp_path / "pricing.py").write_text(mod_src, encoding="utf-8")
    (tmp_path / "tests" / "test_pricing.py").write_text(
        "import unittest, pricing\n"
        "class T(unittest.TestCase):\n"
        "    def test_low(self):\n"
        "        self.assertEqual(pricing.discount(5), 6)\n"
        "    def test_high(self):\n"
        "        self.assertEqual(pricing.discount(12), 20)\n",
        encoding="utf-8",
    )
    sites = find_sites(mod_src, None, "pricing.py")
    # Multiline `# pragma: no mutate` on line 7 must suppress the BinOp on line 7.
    assert not any(s.kind == "op" and s.lineno == 7 for s in sites)

    line_map, imp, dur = build_coverage(str(tmp_path), "tests", ".")
    items = [(s, "ALL" if (s.file, s.lineno) in imp else tuple(line_map.get((s.file, s.lineno), ()))) for s in sites]
    results = run_mutants(str(tmp_path), "tests", items, {"pricing.py": mod_src}, max(5.0, 3.0 * dur), jobs=1, semantic_check=True)
    summary = compute_mutation_score(results)
    assert summary["counts"]["survived"] >= 1
    # Survived cmp (qty >= 10 -> qty > 10) should carry a verified semantic witness {qty: 10}.
    cmp_surv = [r for r in results if r.site.kind == "cmp" and r.status == MutantStatus.SURVIVED]
    assert cmp_surv
    assert cmp_surv[0].semantic_verdict is not None
    assert cmp_surv[0].semantic_verdict.status == VerdictStatus.DIFFERENT
    assert cmp_surv[0].semantic_verdict.verified_witness == {"qty": 10}


def test_historical_commit_diff_and_correlation(tmp_path):
    subprocess.run(["git", "-C", str(tmp_path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "config", "user.name", "Test"], check=True, capture_output=True)

    f = tmp_path / "rules.py"
    f.write_text("def eligible(x):\n    return x >= 10\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "rules.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "v1"], check=True, capture_output=True)

    f.write_text("def eligible(x):\n    return x > 10\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-am", "v2"], check=True, capture_output=True)

    hist = analyze_commit_diff(str(tmp_path), "HEAD~1", "HEAD")
    assert len(hist["regression_candidates"]) == 1
    assert hist["regression_candidates"][0]["verified_witness"] == {"x": 10}

    cs = discover_project(str(tmp_path))
    report = build_correlated_report(str(tmp_path), source_change=cs, historical_analysis=hist)
    assert report.report_sha256
    assert any(fn.evidence_kind == EvidenceKind.RECOMMENDATION for fn in report.findings)


def test_cli_check_expr_json(capsys):
    rc = cli_main(["check-expr", "x >= 10", "x > 10", "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "DIFFERENT"
    assert out["verified_witness"] == {"x": 10}
