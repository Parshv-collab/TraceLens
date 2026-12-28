"""Comprehensive tests for Milestone M3F (Department F — Evidence Correlation & Reporting)."""

from __future__ import annotations

import json
import re
import subprocess
import zlib

import pytest

from tracelens.contracts import (
    CorrelatedFinding,
    DomainAssumption,
    EpistemicStatus,
    EvidenceKind,
    ExecutionRecord,
    MutantStatus,
    MutationResult,
    MutationSite,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.correlation import (
    RefactorVerificationItem,
    build_correlated_report,
    build_evidence_graph,
    build_timeline,
    detect_contradictions,
    verify_refactor,
)
from tracelens.correlation.graph import redact_preserving_schema
from tracelens.history_intel.commits import analyze_commit_diff
from tracelens.reporting import render_html_report, render_pdf_report, render_sarif
from tracelens.source.discovery import discover_project
from tracelens.source.graph import ProjectGraph, SymbolInfo, build_project_graph, compute_change_impact
from tracelens.synthesis.test_synth import SynthesizedTest


def _init_git_repo(path) -> None:
    subprocess.run(["git", "-C", str(path), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "t@example.com"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Tester"], check=True, capture_output=True)


def _git_commit(path, msg: str) -> str:
    subprocess.run(["git", "-C", str(path), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", msg], check=True, capture_output=True)
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _extract_pdf_text_bytes(pdf_bytes: bytes) -> str:
    """Decompress FlateDecode streams in an fpdf2 PDF to verify text is extractable."""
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
    # Extract literal PDF text strings inside (...), honoring escaped parentheses
    text_tokens = re.findall(r"\(((?:\\.|[^\\()])*)\)", "\n".join(chunks))
    cleaned = [t.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\") for t in text_tokens]
    return " ".join(cleaned)


def test_provenance_graph_links_exact_matches_and_rejects_bare_name_false_links(tmp_path):
    (tmp_path / "alpha.py").write_text(
        "def compute(x):\n    return x >= 10\n",
        encoding="utf-8",
    )
    (tmp_path / "beta.py").write_text(
        "def compute(x):\n    return x + 1\n",
        encoding="utf-8",
    )
    cs = discover_project(str(tmp_path))
    pg = build_project_graph(str(tmp_path))

    v_alpha = SemanticVerdict(
        expr_old="x >= 10",
        expr_new="x > 10",
        status=VerdictStatus.DIFFERENT,
        reason="Boundary difference at x=10",
        solver_backend="z3",
        verified_witness={"x": 10},
        replay_outcome=ReplayOutcome(inputs={"x": 10}, old_value_repr="True", new_value_repr="False", diverged=True),
        evidence_id="EV-B-ALPHA",
    )
    v_beta = SemanticVerdict(
        expr_old="x + 1",
        expr_new="1 + x",
        status=VerdictStatus.EQUIVALENT,
        reason="Commutative addition",
        solver_backend="z3",
        evidence_id="EV-B-BETA",
    )

    rt_rec = ExecutionRecord(
        run_id="run-0001",
        timestamp_utc="2026-12-25T07:00:00+00:00",
        entry="alpha.py",
        mode="non_interactive",
        fingerprint=cs.fingerprint,
        exit_status=0,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="abc",
        stderr_sha256="def",
        inputs={"args": []},
        functions_executed=(("alpha.py", "compute"),),
    )

    mut_alpha = MutationResult(
        site=MutationSite("alpha.py", 0, "cmp", None, 2, 2, "x >= 10"),
        mut_src_segment="x > 10",
        status=MutantStatus.SURVIVED,
        attributed_tests=("tests/test_alpha.py::test_low",),
        semantic_verdict=v_alpha,
        evidence_id="EV-D-ALPHA",
    )

    graph = build_evidence_graph(
        source_change=cs,
        source_graph=pg,
        semantic_verdicts=[v_alpha, v_beta],
        semantic_metadata=[
            {"file": "alpha.py", "symbol": "compute", "lineno": 1},
            {"file": "beta.py", "symbol": "compute", "lineno": 1},
        ],
        runtime_records=[rt_rec],
        mutation_results=[mut_alpha],
    )

    node_by_id = {n.evidence_id: n for n in graph.nodes}
    assert "EV-B-ALPHA" in node_by_id
    assert "EV-B-BETA" in node_by_id

    # Verify alpha links to runtime and mutation, while beta (same bare name 'compute' in beta.py) does NOT!
    edges_to_rt = [e for e in graph.edges if node_by_id[e.target_id].kind == "runtime_record"]
    src_ids_to_rt = {e.source_id for e in edges_to_rt}
    assert "EV-B-ALPHA" in src_ids_to_rt
    assert "EV-B-BETA" not in src_ids_to_rt

    # Beta's source node must not link to alpha's semantic or mutation nodes
    beta_src_ids = {n.evidence_id for n in graph.nodes if n.department == "A" and n.file == "beta.py"}
    alpha_targets = {"EV-B-ALPHA", "EV-D-ALPHA"}
    for e in graph.edges:
        if e.source_id in beta_src_ids:
            assert e.target_id not in alpha_targets

    # Verify edge justifications are explicit and non-empty
    assert all(e.justification for e in graph.edges)


def test_detect_all_four_contradiction_categories():
    # 1. Semantic EQUIVALENT vs runtime Behavioural difference / Potential regression on same (file, symbol)
    v_eq = SemanticVerdict(
        expr_old="x + 1",
        expr_new="1 + x",
        status=VerdictStatus.EQUIVALENT,
        reason="Proven equivalent",
        solver_backend="z3",
        evidence_id="EV-B-EQ1",
    )
    rt_cmp_div = {
        "labels": ["Semantic change", "Behavioural difference", "Potential regression"],
        "sections": {
            "change": ["calc.py:1: function:tier modified"],
            "evidence": ["New exception ZeroDivisionError: div at calc.py:3 in tier"],
            "consequence": [],
        },
        "missing_event_reasons": {"previous": [], "current": []},
    }

    # 2a. Semantic DIFFERENT (with verified replay witness) vs SURVIVED on altered symbol/guard
    v_diff = SemanticVerdict(
        expr_old="x >= 10",
        expr_new="x > 10",
        status=VerdictStatus.DIFFERENT,
        reason="Boundary mismatch",
        solver_backend="z3",
        verified_witness={"x": 10},
        replay_outcome=ReplayOutcome(inputs={"x": 10}, old_value_repr="1", new_value_repr="0", diverged=True),
        evidence_id="EV-B-DIFF1",
    )
    mut_surv = MutationResult(
        site=MutationSite("guard.py", 0, "cmp", None, 4, 4, "x >= 10"),
        mut_src_segment="x > 10",
        status=MutantStatus.SURVIVED,
        attributed_tests=("tests/test_guard.py::test_basic",),
        evidence_id="EV-D-SURV1",
    )

    # 2b. Semantic EQUIVALENT vs KILLED mutant on same site
    mut_killed = MutationResult(
        site=MutationSite("calc.py", 1, "op", None, 2, 2, "x + 1"),
        mut_src_segment="1 + x",
        status=MutantStatus.KILLED,
        attributed_tests=("tests/test_calc.py::test_side_effect",),
        semantic_verdict=v_eq,
        evidence_id="EV-D-KILL1",
    )

    # 3. verify_refactor vs history_diff mismatch on same (file, symbol)
    ref_item = RefactorVerificationItem(
        file="rules.py",
        function_name="eligible",
        classification="EQUIVALENT_REFACTOR",
        verdict=v_eq,
    )
    hist = {
        "head_metadata": {"sha": "deadbeef1234", "author_date": "2026-12-25T06:00:00Z", "subject": "change"},
        "expression_diffs": [
            {
                "file": "rules.py",
                "context": "eligible()",
                "lineno_old": 1,
                "lineno_new": 1,
                "symbol_old": "eligible",
                "symbol_new": "eligible",
                "classification": "behavioural_change_verified",
                "diff_verified": True,
                "verdict": v_diff.to_dict(),
            }
        ],
        "regression_candidates": [
            {
                "file": "rules.py",
                "context": "eligible()",
                "lineno_new": 1,
                "verified_witness": {"x": 10},
            }
        ],
    }

    # 4. Incomplete/truncated runtime trace paired with "Unchanged" claim
    trunc_rec = ExecutionRecord(
        run_id="run-trunc",
        timestamp_utc="2026-12-25T06:30:00Z",
        entry="calc.py",
        mode="non_interactive",
        fingerprint="fp1",
        exit_status=0,
        complete=False,
        truncated=True,
        timed_out=False,
        interrupted=False,
        stdout_sha256="111",
        stderr_sha256="222",
        inputs={},
        functions_executed=(("calc.py", "tier"),),
        missing_event_reasons=("event_cap_reached_truncated",),
    )
    rt_cmp_unchanged = {
        "labels": ["Unchanged"],
        "sections": {"evidence": ["No differences observed."]},
        "missing_event_reasons": {"previous": [], "current": ["event_cap_reached_truncated"]},
    }

    graph_main = build_evidence_graph(
        semantic_verdicts=[v_eq, v_diff],
        semantic_metadata=[
            {"file": "calc.py", "symbol": "tier", "lineno": 1},
            {"file": "guard.py", "symbol": "check", "lineno": 4},
        ],
        runtime_comparison=rt_cmp_div,
        mutation_results=[mut_surv, mut_killed],
        historical_analysis=hist,
        refactor_items=[ref_item],
    )
    cats_main = {c.category for c in graph_main.contradictions}
    assert "semantic_vs_runtime_divergence" in cats_main
    assert "semantic_vs_mutation_mismatch" in cats_main
    assert "refactor_vs_history_mismatch" in cats_main

    # Check both 2a and 2b are represented
    mut_contras = [c for c in graph_main.contradictions if c.category == "semantic_vs_mutation_mismatch"]
    assert any("SURVIVED" in c.summary for c in mut_contras)
    assert any("KILLED" in c.summary for c in mut_contras)

    # Check category 4 explicitly
    graph_trunc = build_evidence_graph(
        semantic_verdicts=[v_eq],
        semantic_metadata=[{"file": "calc.py", "symbol": "tier", "lineno": 1}],
        runtime_records=[trunc_rec],
        runtime_comparison=rt_cmp_unchanged,
    )
    cats_trunc = {c.category for c in graph_trunc.contradictions}
    assert "incomplete_trace_unchanged_claim" in cats_trunc


def test_seven_way_epistemic_status_uncertainty_and_timeline(tmp_path):
    (tmp_path / "mod.py").write_text("def f(x):\n    return x >= 10\n", encoding="utf-8")
    cs = discover_project(str(tmp_path))
    pg = build_project_graph(str(tmp_path))
    impact = compute_change_impact(pg, {"mod.py": {2}})

    v_verified = SemanticVerdict(
        expr_old="x >= 10",
        expr_new="x > 10",
        status=VerdictStatus.DIFFERENT,
        reason="Boundary differs",
        solver_backend="z3",
        verified_witness={"x": 10},
        replay_outcome=ReplayOutcome(inputs={"x": 10}, old_value_repr="True", new_value_repr="False", diverged=True),
        evidence_id="EV-B-VER",
    )
    v_equiv = SemanticVerdict(
        expr_old="x + x",
        expr_new="2 * x",
        status=VerdictStatus.EQUIVALENT,
        reason="Proven by Z3",
        solver_backend="z3",
        assumptions=DomainAssumption(var_types={"x": "int"}, bounded_exhaustive=True),
        domain_summary="Bounded exhaustive [0..10]",
        evidence_id="EV-B-SOL",
    )
    v_unk = SemanticVerdict(
        expr_old="x ** 3",
        expr_new="x * x * x",
        status=VerdictStatus.UNSUPPORTED,
        reason="Power operator outside subset",
        evidence_id="EV-B-UNK",
    )

    mut_surv_hyp = MutationResult(
        site=MutationSite("mod.py", 0, "op", None, 2, 2, "x >= 10"),
        mut_src_segment="x == 10",
        status=MutantStatus.SURVIVED,
        attributed_tests=("tests/test_mod.py::test_a",),
        evidence_id="EV-D-HYP",
    )
    mut_surv_rec = MutationResult(
        site=MutationSite("mod.py", 1, "cmp", None, 2, 2, "x >= 10"),
        mut_src_segment="x > 10",
        status=MutantStatus.SURVIVED,
        attributed_tests=("tests/test_mod.py::test_a",),
        semantic_verdict=v_verified,
        evidence_id="EV-D-REC",
    )

    rt_rec = ExecutionRecord(
        run_id="run-0001",
        timestamp_utc="2026-12-25T07:10:00+00:00",
        entry="mod.py",
        mode="non_interactive",
        fingerprint=cs.fingerprint,
        exit_status=0,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="aaa",
        stderr_sha256="bbb",
        inputs={},
        functions_executed=(("mod.py", "f"),),
    )

    report = build_correlated_report(
        str(tmp_path),
        source_change=cs,
        source_graph=pg,
        impact_analysis=impact,
        semantic_verdicts=[v_verified, v_equiv, v_unk],
        semantic_metadata=[
            {"file": "mod.py", "symbol": "f", "lineno": 2},
            {"file": "mod.py", "symbol": "f", "lineno": 2},
            {"file": "mod.py", "symbol": "f", "lineno": 2},
        ],
        runtime_records=[rt_rec],
        mutation_results=[mut_surv_hyp, mut_surv_rec],
        evolution_timelines=[
            {
                "file": "mod.py",
                "symbol": "f",
                "steps": [
                    {
                        "commit": "1111aaaa2222",
                        "author_date": "2026-12-24T12:00:00+00:00",
                        "subject": "Adjust boundary",
                        "file_old": "mod.py",
                        "file_new": "mod.py",
                        "symbol_old": "f",
                        "symbol_new": "f",
                        "classification": "behavioural_change_verified",
                        "verdict": v_verified.to_dict(),
                        "verified_witness": {"x": 10},
                    }
                ],
            }
        ],
    )

    node_statuses = {EpistemicStatus(n["epistemic_status"]) for n in report.evidence_graph["nodes"]}
    assert node_statuses == set(EpistemicStatus)

    # Check CorrelatedFindings carry epistemic_status, confidence, uncertainty_reasons, and related_evidence_ids
    by_eid = {f.evidence_id: f for f in report.findings if f.evidence_id}
    assert by_eid["EV-B-VER"].epistemic_status == EpistemicStatus.INDEPENDENTLY_VERIFIED
    assert by_eid["EV-B-VER"].confidence == "high"
    assert by_eid["EV-B-SOL"].epistemic_status == EpistemicStatus.SOLVER_DERIVED
    assert by_eid["EV-B-SOL"].uncertainty_reasons  # bounded exhaustive domain recorded
    assert by_eid["EV-B-UNK"].epistemic_status == EpistemicStatus.UNKNOWN_UNSUPPORTED
    assert by_eid["EV-D-HYP"].epistemic_status == EpistemicStatus.HYPOTHESIS
    assert by_eid["EV-D-REC"].epistemic_status == EpistemicStatus.RECOMMENDATION
    assert by_eid["EV-B-VER"].related_evidence_ids

    # Check deterministic timeline ordering (earliest dated event first)
    assert len(report.timeline) >= 4
    seqs = [t["seq"] for t in report.timeline]
    assert seqs == list(range(1, len(report.timeline) + 1))
    assert report.timeline[0]["commit"] == "1111aaaa2222"


def test_verify_refactor_class_methods_and_intentional_change_corroboration(tmp_path):
    _init_git_repo(tmp_path)
    svc = tmp_path / "order.py"
    svc.write_text(
        "class OrderService:\n"
        "    def fee(self, amount, vip):\n"
        "        if vip:\n"
        "            return 0\n"
        "        if amount >= 100:\n"
        "            return 10\n"
        "        return 20\n"
        "\n"
        "    def tax(self, x):\n"
        "        if x >= 10:\n"
        "            return 1\n"
        "        return 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(tmp_path, "v1")

    svc.write_text(
        "class OrderService:\n"
        "    def fee(self, amount, vip):\n"
        "        if vip:\n"
        "            return 0\n"
        "        if amount > 100:\n"
        "            return 10\n"
        "        return 20\n"
        "\n"
        "    def tax(self, x):\n"
        "        res = 0\n"
        "        if x >= 10:\n"
        "            res = 1\n"
        "        return res\n",
        encoding="utf-8",
    )
    c2 = _git_commit(tmp_path, "v2")

    dom = DomainAssumption(var_types={"amount": "int", "vip": "bool", "x": "int"}, int_bounds=(0, 150))

    # Without corroboration inputs -> preserves SILENT_BUG_DETECTED on DIFFERENT
    items_default = verify_refactor(str(tmp_path), c1, c2, use_mined_domains=False, assumptions=dom)
    by_fn = {i.function_name: i for i in items_default}
    assert by_fn["OrderService.fee"].classification == "SILENT_BUG_DETECTED"
    assert by_fn["OrderService.tax"].classification == "EQUIVALENT_REFACTOR"

    # With tested_symbols + no runtime regression -> classifies as INTENTIONAL_CHANGE
    items_tested = verify_refactor(
        str(tmp_path),
        c1,
        c2,
        use_mined_domains=False,
        assumptions=dom,
        tested_symbols={"order.py:OrderService.fee"},
        runtime_comparison={"labels": ["Execution trace difference"], "sections": {"change": []}},
    )
    by_fn_tested = {i.function_name: i for i in items_tested}
    assert by_fn_tested["OrderService.fee"].classification == "INTENTIONAL_CHANGE"


def test_html_xss_escaping_zero_cdn_and_interactive_panels(tmp_path):
    (tmp_path / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    cs = discover_project(str(tmp_path))

    xss_payload = "</script><script>alert(1)</script><img src=x onerror=alert(1)>"
    v_xss = SemanticVerdict(
        expr_old=xss_payload,
        expr_new="x + 1",
        status=VerdictStatus.DIFFERENT,
        reason=f"Drift {xss_payload}",
        solver_backend="z3",
        verified_witness={"x": xss_payload},
        replay_outcome=ReplayOutcome(inputs={"x": 1}, old_value_repr="1", new_value_repr="2", diverged=True),
        evidence_id="EV-B-XSS",
    )
    report = build_correlated_report(
        str(tmp_path),
        source_change=cs,
        semantic_verdicts=[v_xss],
        semantic_metadata=[{"file": "app.py", "symbol": xss_payload, "lineno": 1, "commit": xss_payload}],
        historical_analysis={
            "head_metadata": {"sha": "abc123", "author_date": "2026-12-25T07:00:00Z", "subject": xss_payload},
            "expression_diffs": [],
            "regression_candidates": [
                {
                    "file": "app.py",
                    "context": xss_payload,
                    "lineno_new": 1,
                    "verified_witness": {"sym": xss_payload},
                }
            ],
        },
    )
    synth = [
        SynthesizedTest(
            name=f"test_{xss_payload}",
            file="app.py",
            lineno=1,
            function_name=xss_payload,
            witness={"x": xss_payload},
            code=f"assert '{xss_payload}'",
            framework="pytest",
            verified_passes_original=True,
            verified_kills_mutant=True,
        )
    ]

    html_out = render_html_report(report, synthesized_tests=synth)

    # Zero-CDN check
    assert "http://" not in html_out
    assert "https://" not in html_out
    # XSS breakout checks
    assert "<script>alert(1)</script>" not in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out
    assert "</script><script>" not in html_out
    assert "&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    # Inside embedded JSON script block, '</' must be escaped
    m_json = re.search(r'<script id="tl-summary-data" type="application/json">(.*?)</script>', html_out, flags=re.DOTALL)
    assert m_json is not None
    assert "</script>" not in m_json.group(1)

    # Interactive panels & filters present
    assert 'data-group="epistemic"' in html_out
    assert 'data-group="dept"' in html_out
    assert "Detected Contradictions" in html_out
    assert "Investigation Timeline" in html_out
    assert "Evidence Provenance Graph" in html_out


def test_secret_redaction_and_extractable_pdf_and_sarif_v2(tmp_path):
    (tmp_path / "app.py").write_text("def auth_check(x):\n    return x >= 10\n", encoding="utf-8")
    cs = discover_project(str(tmp_path))

    secret_openai = "sk-secretkey1234567890abcd"
    secret_gh = "ghp_1234567890abcdefghij123456"
    v_secret = SemanticVerdict(
        expr_old=f"token == '{secret_openai}'",
        expr_new="True",
        status=VerdictStatus.DIFFERENT,
        reason=f"Leaked {secret_gh} — check → Unicode ≥ ≤ ≠",
        solver_backend="z3",
        verified_witness={"api_key": secret_openai, "x": 10},
        replay_outcome=ReplayOutcome(inputs={"x": 10}, old_value_repr="True", new_value_repr="False", diverged=True),
        evidence_id="EV-B-SEC",
    )

    report = build_correlated_report(
        str(tmp_path),
        source_change=cs,
        semantic_verdicts=[v_secret],
        semantic_metadata=[{"file": "app.py", "symbol": "auth_check", "lineno": 1}],
        runtime_comparison={
            "labels": ["Behavioural difference"],
            "sections": {"evidence": [f"Observed token {secret_openai} and {secret_gh}"]},
        },
    )

    # Secrets must be scrubbed in CorrelatedReport itself
    rep_json = json.dumps(report.to_dict())
    assert secret_openai not in rep_json
    assert secret_gh not in rep_json
    assert "[REDACTED]" in rep_json

    # HTML secret check
    html_out = render_html_report(report)
    assert secret_openai not in html_out
    assert secret_gh not in html_out

    # PDF generation with Unicode + long findings + extractable text check
    long_finding = CorrelatedFinding(
        finding_id="REC-0099",
        evidence_kind=EvidenceKind.RECOMMENDATION,
        title="Unicode & Long Check — alpha → beta ≥ 10",
        summary=("VeryLongTokenWithoutSpaces_" + "X" * 120 + " ") * 4,
        file="app.py",
        lineno=1,
        evidence_id="EV-B-SEC",
        epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
        confidence="high",
        uncertainty_reasons=("Bounded domain assumption ≥ 0",),
        related_evidence_ids=tuple(n["evidence_id"] for n in report.evidence_graph["nodes"][:2]),
    )
    from dataclasses import replace

    rep_for_pdf = replace(report, findings=(*report.findings, long_finding))
    pdf_path = tmp_path / "dept_f_report.pdf"
    render_pdf_report(rep_for_pdf, str(pdf_path))
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    extracted = _extract_pdf_text_bytes(pdf_bytes)
    assert secret_openai not in extracted
    assert secret_gh not in extracted
    assert "Provenance Manifest" in extracted
    assert "Executive Summary" in extracted
    assert "Detected Contradictions" in extracted
    assert "Correlated Evidence Findings" in extracted

    # SARIF v2.1.0 schema checks
    sarif = render_sarif(rep_for_pdf)
    sarif_str = json.dumps(sarif)
    assert secret_openai not in sarif_str
    assert secret_gh not in sarif_str
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    run0 = sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "TraceLens"
    assert len(run0["tool"]["driver"]["rules"]) >= 2
    assert len(run0["invocations"]) == 1
    assert run0["invocations"][0]["properties"]["reportSha256"] == rep_for_pdf.report_sha256

    rec_res = [r for r in run0["results"] if r["properties"]["findingId"] == "REC-0099"][0]
    assert rec_res["properties"]["epistemicStatus"] == "independently_verified"
    assert rec_res["properties"]["evidenceId"] == "EV-B-SEC"
    assert rec_res["properties"]["confidence"] == "high"
    assert "relatedLocations" in rec_res and len(rec_res["relatedLocations"]) >= 1


def test_source_graph_sensitive_symbol_names_not_redacted_while_var_snapshots_are(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "auth.py").write_text("def password_option():\n    return True\n", encoding="utf-8")
    (tmp_path / "pkg" / "parser.py").write_text("def _scan_tokens():\n    return []\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "conf.py").write_text("author = 'Click Team'\n", encoding="utf-8")

    cs = discover_project(str(tmp_path))
    pg = ProjectGraph(
        repo_root=str(tmp_path),
        symbols={
            "pkg.auth:password_option": SymbolInfo(
                qualname="pkg.auth:password_option",
                kind="function",
                file="pkg/auth.py",
                lineno=1,
                end_lineno=2,
                calls=("pkg.parser:_scan_tokens",),
            ),
            "pkg.parser:_scan_tokens": SymbolInfo(
                qualname="pkg.parser:_scan_tokens",
                kind="function",
                file="pkg/parser.py",
                lineno=1,
                end_lineno=2,
            ),
            "docs.conf:author": SymbolInfo(
                qualname="docs.conf:author",
                kind="variable",
                file="docs/conf.py",
                lineno=1,
                end_lineno=1,
            ),
        },
        imports={"pkg.auth": ("pkg.parser:token_helper",)},
        call_edges=(("pkg.auth:password_option", "pkg.parser:_scan_tokens", "direct"),),
        class_bases={"pkg.auth:TokenAuth": ("object",)},
    )

    # 1. redact_preserving_schema preserves symbol-map dicts while scrubbing inline tokens & runtime vars
    scrubbed_pg = redact_preserving_schema(pg.to_dict())
    for qn in ("pkg.auth:password_option", "pkg.parser:_scan_tokens", "docs.conf:author"):
        assert isinstance(scrubbed_pg["symbols"][qn], dict)
        assert scrubbed_pg["symbols"][qn]["qualname"] == qn
    assert scrubbed_pg["class_bases"]["pkg.auth:TokenAuth"] == ["object"]
    assert scrubbed_pg["imports"]["pkg.auth"] == ["pkg.parser:token_helper"]

    secret_api = "plaintext-api-secret-value"
    secret_pw = "plaintext-password-value"
    secret_tok = "sk-AbCdEfGhIjKlMnOpQrStUvWx"
    rt_rec = ExecutionRecord(
        run_id="run-click-01",
        timestamp_utc="2026-12-26T00:00:00+00:00",
        entry="pkg/auth.py",
        mode="non_interactive",
        fingerprint=cs.fingerprint,
        exit_status=0,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="aaa",
        stderr_sha256="bbb",
        inputs={"args": []},
        functions_executed=(("pkg/auth.py", "password_option"),),
        var_snapshots=(
            {
                "file": "pkg/auth.py",
                "func": "password_option",
                "vars": {"api_key": secret_api, "password": secret_pw, "count": 3},
            },
        ),
        state_transitions=(
            {"file": "pkg/auth.py", "func": "password_option", "vars": {"token": secret_tok}},
        ),
        type_observations={"pkg/auth.py:password_option:token": ["str"]},
    )

    scrubbed_rt = redact_preserving_schema(rt_rec.to_dict())
    assert scrubbed_rt["var_snapshots"][0]["vars"]["api_key"] == "[REDACTED]"
    assert scrubbed_rt["var_snapshots"][0]["vars"]["password"] == "[REDACTED]"
    assert scrubbed_rt["var_snapshots"][0]["vars"]["count"] == 3
    assert scrubbed_rt["state_transitions"][0]["vars"]["token"] == "[REDACTED]"
    assert scrubbed_rt["type_observations"]["pkg/auth.py:password_option:token"] == ["str"]

    # 2. build_evidence_graph and build_correlated_report handle sensitive symbol names without error
    graph = build_evidence_graph(
        source_change=cs,
        source_graph=pg,
        runtime_records=[rt_rec],
    )
    sym_nodes = {n.symbol: n for n in graph.nodes if n.kind == "project_symbol"}
    assert "pkg.auth:password_option" in sym_nodes
    assert "pkg.parser:_scan_tokens" in sym_nodes
    assert "docs.conf:author" in sym_nodes

    report = build_correlated_report(
        str(tmp_path),
        source_change=cs,
        source_graph=pg,
        runtime_records=[rt_rec],
    )
    rep_sym_nodes = {n["symbol"] for n in report.evidence_graph["nodes"] if n["kind"] == "project_symbol"}
    assert {"pkg.auth:password_option", "pkg.parser:_scan_tokens", "docs.conf:author"} <= rep_sym_nodes
    rep_json = json.dumps(report.to_dict())
    assert secret_api not in rep_json
    assert secret_pw not in rep_json
    assert secret_tok not in rep_json

    # 3. build_evidence_graph defensively skips non-dict symbol entries
    malformed_sg = {
        "symbols": {
            "pkg.auth:broken": "[REDACTED]",
            "pkg.auth:password_option": pg.symbols["pkg.auth:password_option"].to_dict(),
        }
    }
    defensive_graph = build_evidence_graph(source_graph=malformed_sg)
    defensive_syms = {n.symbol for n in defensive_graph.nodes if n.kind == "project_symbol"}
    assert defensive_syms == {"pkg.auth:password_option"}
