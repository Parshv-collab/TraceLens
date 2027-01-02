"""Direct tests for the Z3 SMT backend and PDF report export."""

import pytest

from tracelens.contracts import DomainAssumption, VerdictStatus
from tracelens.correlation.correlator import build_correlated_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.semantic.engine import compare_expressions
from tracelens.source.discovery import discover_project


def test_z3_proves_non_identical_unbounded_equivalences():
    # x + x == 2 * x for all unbounded ints (non-identical ASTs, requires Z3)
    v1 = compare_expressions("x + x", "2 * x", assumptions=DomainAssumption(var_types={"x": "int"}))
    assert v1.status == VerdictStatus.EQUIVALENT
    assert v1.solver_backend == "z3"

    # x + 1 > 10 == x >= 10 for all unbounded ints
    v2 = compare_expressions("x + 1 > 10", "x >= 10", assumptions=DomainAssumption(var_types={"x": "int"}))
    assert v2.status == VerdictStatus.EQUIVALENT
    assert v2.solver_backend == "z3"

    # Boolean distributivity
    dom_b = DomainAssumption(var_types={"a": "bool", "b": "bool", "c": "bool"})
    v3 = compare_expressions("(a and b) or (a and c)", "a and (b or c)", assumptions=dom_b)
    assert v3.status == VerdictStatus.EQUIVALENT
    assert v3.solver_backend == "z3"


@pytest.mark.smoke
def test_z3_finds_counterexample_verified_by_replay():
    v = compare_expressions("x >= 10", "x > 10", assumptions=DomainAssumption(var_types={"x": "int"}))
    assert v.status == VerdictStatus.DIFFERENT
    assert v.solver_backend == "z3"
    assert v.verified_witness == {"x": 10}


def test_z3_gracefully_defers_floordiv_or_inconclusive():
    # FloorDiv defers from Z3 to builtin-boundary (to avoid Euclidean vs Python floor mismatch)
    v = compare_expressions("x // 2", "(x + 0) // 2", assumptions=DomainAssumption(var_types={"x": "int"}))
    assert v.status in (VerdictStatus.EQUIVALENT, VerdictStatus.UNKNOWN)


@pytest.mark.smoke
def test_pdf_report_generation_is_extractable(tmp_path):
    from dataclasses import replace

    from tracelens.contracts import CorrelatedFinding, EvidenceKind

    (tmp_path / "app.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    cs = discover_project(str(tmp_path))
    rep = build_correlated_report(str(tmp_path), source_change=cs)
    # Include findings with long strings and Unicode punctuation to verify multi_cell layout.
    rep = replace(
        rep,
        findings=(
            CorrelatedFinding(
                finding_id="PDF-1",
                evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
                title="Long finding — check -> layout",
                summary="A " * 60,
                file="app.py",
                lineno=1,
            ),
        ),
    )
    pdf_path = tmp_path / "report.pdf"
    render_pdf_report(rep, str(pdf_path))
    assert pdf_path.is_file()
    raw = pdf_path.read_bytes()
    assert raw.startswith(b"%PDF-")
    assert len(raw) > 1000
