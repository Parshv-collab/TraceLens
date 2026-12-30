"""Integration tests for Stage 3.1 P4 correlation, reporting, and round-trip serialization."""

from __future__ import annotations

from pathlib import Path

from tracelens.contracts import (
    CorrelatedReport,
    DomainAssumption,
    EpistemicStatus,
    EvidenceKind,
    InputOrigin,
    InvestigationResult,
    PropagationEpistemic,
    ProvenanceManifest,
    SemanticVerdict,
    VerdictStatus,
    investigation_result_from_dict,
)
from tracelens.correlation.graph import build_evidence_graph
from tracelens.correlation.root_cause import (
    _append_prop_findings,
    build_root_cause_groups,
    enrich_group_evidence_ids,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.security import ExecutionPolicy
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_p4_proven_end_to_end_correlation_reporting_and_roundtrip(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef guard_only(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        **old_files,
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n",
    }
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x",
        expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT,
        reason="Diverges for x >= 10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
        input_origin=InputOrigin.TYPE_ANNOTATION,
    )
    reports = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[verdict],
        semantic_metadata=[{"file": "core.py", "symbol": "callee", "lineno": 1}],
        old_files=old_files, new_files=new_files,
        base_rev="HEAD~1", head_rev="HEAD",
        policy=ExecutionPolicy(allow_execution=False, allow_sandboxed_propagation=False),
    )
    assert reports[0].caller_impacts[0].propagation_status == PropagationEpistemic.PROVEN

    ev_graph = build_evidence_graph(semantic_verdicts=[verdict], propagation_reports=reports)
    prop_nodes = [n for n in ev_graph.nodes if n.kind == "caller_propagation"]
    assert len(prop_nodes) == 1
    assert prop_nodes[0].epistemic_status == EpistemicStatus.SOLVER_DERIVED

    raw_groups = build_root_cause_groups(propagation_reports=reports, evidence_nodes=ev_graph.nodes)
    groups = enrich_group_evidence_ids([g.to_dict() for g in raw_groups], ev_graph.nodes)
    prov = ProvenanceManifest(
        schema_version="1.0.0", platform_version="0.1.0", timestamp_utc="2026-12-30T00:00:00Z",
        python_version="3.14", platform="linux", repo_root=str(tmp_path), git_revision="HEAD",
        config_sha256="0" * 64, input_sha256="0" * 64,
    )
    corr_rep = CorrelatedReport(
        report_sha256="0" * 64, provenance=prov, findings=(),
    )
    inv = InvestigationResult(
        investigation_id="inv-p4-1",
        report_sha256="0" * 64,
        provenance=prov,
        correlated_report=corr_rep,
        semantic_verdicts=(verdict,),
        nodes=ev_graph.nodes,
        edges=ev_graph.edges,
        propagation_reports=reports,
        root_cause_groups=tuple(groups),
    )
    rehydrated = investigation_result_from_dict(inv.to_dict())
    re_cert = rehydrated.propagation_reports[0]["caller_impacts"][0]["inversion_diagnostics"]["proof_certificate"]
    assert re_cert["proven"] is True
    assert re_cert["proposition"] == "callee_divergence_unreachable_within_modeled_domain"

    from tracelens.security import RedactionPolicy
    node_by_id = {n.evidence_id: n for n in ev_graph.nodes}
    prop_findings = _append_prop_findings(reports, node_by_id, lambda pid: (), lambda pfx: f"{pfx}-1", RedactionPolicy())
    assert len(prop_findings) == 1
    assert prop_findings[0].evidence_kind == EvidenceKind.SOLVER_RESULT
    assert prop_findings[0].epistemic_status == EpistemicStatus.SOLVER_DERIVED

    pdf_out = tmp_path / "report.pdf"
    html_txt = render_html_report(rehydrated.correlated_report, investigation=rehydrated)
    render_pdf_report(rehydrated.correlated_report, pdf_out, investigation=rehydrated)
    sarif_obj = render_sarif(rehydrated.correlated_report, investigation=rehydrated)
    assert "callee_divergence_unreachable_within_modeled_domain" in html_txt
    assert "proof_certificate" in html_txt
    assert pdf_out.read_bytes().startswith(b"%PDF-")
    assert sarif_obj["version"] == "2.1.0"
