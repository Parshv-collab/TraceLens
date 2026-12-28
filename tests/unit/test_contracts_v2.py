"""Tests for Milestone M1 shared v2 contracts and backward compatibility."""

from dataclasses import FrozenInstanceError
import json
import pytest

from tracelens.contracts import (
    INVESTIGATION_SCHEMA_VERSION,
    PLATFORM_VERSION,
    SCHEMA_VERSION,
    AstSpan,
    Contradiction,
    CorrelatedFinding,
    CorrelatedReport,
    DomainAssumption,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceKind,
    EvidenceNode,
    ExecutionRecord,
    FileChangeSummary,
    InvestigationResult,
    MutantStatus,
    MutationResult,
    MutationSite,
    ProvenanceManifest,
    ReplayOutcome,
    SemanticVerdict,
    SourceChangeSet,
    TimelineEntry,
    VerdictStatus,
)
from tracelens.security import build_provenance, sha256_json


def _sample_provenance(tmp_path) -> ProvenanceManifest:
    return build_provenance(str(tmp_path), {"k": "v"}, {"in": 1})


def test_version_constants_and_enums():
    assert SCHEMA_VERSION == "1.0.0"
    assert PLATFORM_VERSION == "0.1.0"
    assert INVESTIGATION_SCHEMA_VERSION == "2.0.0"

    assert [s.value for s in EpistemicStatus] == [
        "directly_observed",
        "solver_derived",
        "independently_verified",
        "correlated",
        "hypothesis",
        "recommendation",
        "unknown_unsupported",
    ]
    assert MutantStatus.EQUIVALENT.value == "equivalent"
    # Existing MutantStatus members preserved
    for name in ("KILLED", "SURVIVED", "CRASHED", "TIMEOUT", "UNCOVERED", "UNSUPPORTED"):
        assert hasattr(MutantStatus, name)


def test_existing_positional_constructors_preserved(tmp_path):
    prov = _sample_provenance(tmp_path)
    assert prov.schema_version == "1.0.0"

    dom = DomainAssumption({"x": "int"}, (-5, 5))
    assert dom.modelled_domain == "int_bool_none"
    assert dom.allow_str_container is False
    assert dom.max_loop_iterations == 8
    assert dom.allow_exceptions is True
    assert dom.str_max_len == 32
    assert dom.container_max_len == 16
    assert dom.bounded_exhaustive is False

    replay = ReplayOutcome({"x": 1}, "1", "2", None, None, True, None)
    verdict = SemanticVerdict(
        "x + 1",
        "x + 2",
        VerdictStatus.DIFFERENT,
        "diverged",
        dom,
        "z3",
        {"x": 1},
        {"x": 1},
        replay,
        "x + 1",
        "x + 2",
        SCHEMA_VERSION,
    )
    assert verdict.domain_summary == ""
    assert verdict.path_count == 0
    assert verdict.exceptions_modelled is False
    assert verdict.evidence_id is None

    rec = ExecutionRecord(
        "run-0001",
        "2026-01-01T00:00:00Z",
        "main.py",
        "script",
        "abc",
        0,
        True,
        False,
        False,
        False,
        "out",
        "err",
        {"args": []},
    )
    assert rec.duration_ms is None
    assert rec.peak_memory_kb is None
    assert rec.threads_observed == 1
    assert rec.missing_event_reasons == ()
    assert rec.state_transitions == ()
    assert rec.type_observations == {}

    site = MutationSite("app.py", 0, "op", 0, 1, 1, "x + 1")
    mut = MutationResult(site, "x - 1", MutantStatus.KILLED, ("test_a",), "killed", verdict)
    assert mut.explanation == ""
    assert mut.equivalent_reason == ""
    assert mut.duration_ms is None
    assert mut.evidence_id is None

    finding = CorrelatedFinding("F-1", EvidenceKind.VERIFIED_OBSERVATION, "Title", "Summary", "app.py", 1, verdict, mut, {"a": 1})
    assert finding.evidence_id is None
    assert finding.epistemic_status is None
    assert finding.confidence == "medium"
    assert finding.uncertainty_reasons == ()
    assert finding.related_evidence_ids == ()

    report = CorrelatedReport("deadbeef", prov, (finding,), {"total_findings": 1}, ("lim1",), SCHEMA_VERSION)
    assert report.evidence_graph == {}
    assert report.contradictions == ()
    assert report.timeline == ()


def test_contracts_are_frozen(tmp_path):
    node = EvidenceNode(
        evidence_id="EV-1",
        department="A",
        epistemic_status=EpistemicStatus.DIRECTLY_OBSERVED,
        kind="ast_diff",
        title="Ast diff",
        summary="Modified function",
    )
    with pytest.raises(FrozenInstanceError):
        node.title = "changed"  # type: ignore[misc]

    edge = EvidenceEdge("E-1", "EV-1", "EV-2", "impacts", "call edge")
    with pytest.raises(FrozenInstanceError):
        edge.relation = "other"  # type: ignore[misc]


def test_correlated_finding_epistemic_serialization():
    f_none = CorrelatedFinding("F-1", EvidenceKind.HYPOTHESIS, "T", "S")
    d_none = f_none.to_dict()
    assert d_none["epistemic_status"] is None
    assert type(d_none["evidence_kind"]) is str
    assert d_none["evidence_kind"] == "HYPOTHESIS"

    f_set = CorrelatedFinding(
        finding_id="F-2",
        evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
        title="Verified",
        summary="Replay confirmed",
        epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
        uncertainty_reasons=("bounded_loop",),
        related_evidence_ids=("EV-1", "EV-2"),
    )
    d_set = f_set.to_dict()
    assert type(d_set["epistemic_status"]) is str
    assert d_set["epistemic_status"] == "independently_verified"
    assert d_set["uncertainty_reasons"] == ["bounded_loop"]
    assert d_set["related_evidence_ids"] == ["EV-1", "EV-2"]
    assert json.loads(json.dumps(d_set)) == d_set


def test_v2_contracts_json_roundtrip(tmp_path):
    prov = _sample_provenance(tmp_path)
    dom = DomainAssumption(
        var_types={"s": "str"},
        int_bounds=None,
        modelled_domain="str_container",
        allow_str_container=True,
        max_loop_iterations=4,
        allow_exceptions=True,
        str_max_len=16,
        container_max_len=8,
        bounded_exhaustive=True,
    )
    verdict = SemanticVerdict(
        expr_old="len(s)",
        expr_new="0",
        status=VerdictStatus.DIFFERENT,
        reason="replay diverged",
        assumptions=dom,
        solver_backend="python_replay",
        verified_witness={"s": "hi"},
        replay_outcome=ReplayOutcome(inputs={"s": "hi"}, old_value_repr="2", new_value_repr="0", diverged=True),
        domain_summary="str(max_len=16)",
        path_count=2,
        exceptions_modelled=True,
        evidence_id="EV-B-1",
    )
    site = MutationSite("mod.py", 1, "cmp", 0, 5, 5, "x >= 1")
    mut = MutationResult(
        site=site,
        mut_src_segment="x > 1",
        status=MutantStatus.EQUIVALENT,
        attributed_tests=("test_x",),
        semantic_verdict=verdict,
        explanation="Proven equivalent under guard",
        equivalent_reason="x != 1 invariant",
        duration_ms=12.5,
        evidence_id="EV-D-1",
    )
    rec = ExecutionRecord(
        run_id="run-0001",
        timestamp_utc="2026-12-25T00:00:00Z",
        entry="mod.py",
        mode="script",
        fingerprint="fp1",
        exit_status=0,
        complete=True,
        truncated=False,
        timed_out=False,
        interrupted=False,
        stdout_sha256="aa",
        stderr_sha256="bb",
        inputs={"args": []},
        functions_executed=(("mod.py", "f"),),
        call_edges=((("mod.py", "<module>"), ("mod.py", "f")),),
        provenance=prov,
        duration_ms=42.1,
        peak_memory_kb=1024,
        threads_observed=2,
        missing_event_reasons=("trace_lines=False",),
        state_transitions=({"line": 5, "vars": {"x": "1"}},),
        type_observations={"mod.py:f.x": ["int"]},
    )
    node = EvidenceNode(
        evidence_id="EV-B-1",
        department="B",
        epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
        kind="semantic_verdict",
        title="Divergence",
        summary="len(s) != 0",
        file="mod.py",
        lineno=5,
        symbol="f",
        commit="abc1234",
        confidence="high",
        uncertainty=("bounded_str",),
        payload={"witness": {"s": "hi"}, "status": VerdictStatus.DIFFERENT},
    )
    edge = EvidenceEdge(
        edge_id="EDGE-1",
        source_id="EV-A-1",
        target_id="EV-B-1",
        relation="models",
        justification="Shared file+symbol mod.py:f",
        evidence_refs=("EV-A-1", "EV-B-1"),
    )
    contra = Contradiction(
        contradiction_id="CONTRA-1",
        evidence_ids=("EV-B-1", "EV-D-1"),
        category="semantic_vs_mutation",
        summary="Divergent verdict vs equivalent mutant tag",
        severity="error",
    )
    tline = TimelineEntry(
        seq=1,
        timestamp_utc="2026-12-25T00:00:00Z",
        commit="abc1234",
        department="B",
        event_type="verdict_emitted",
        summary="Witness verified",
        evidence_ids=("EV-B-1",),
    )
    finding = CorrelatedFinding(
        finding_id="F-1",
        evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
        title="Verified divergence",
        summary="Diverged on s='hi'",
        file="mod.py",
        lineno=5,
        semantic_verdict=verdict,
        mutation_result=mut,
        evidence_id="EV-B-1",
        epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
        confidence="high",
        uncertainty_reasons=(),
        related_evidence_ids=("EV-D-1",),
    )
    rep = CorrelatedReport(
        report_sha256="1234",
        provenance=prov,
        findings=(finding,),
        summary_metrics={"total_findings": 1},
        limitations=("Not an OS sandbox",),
        evidence_graph={"nodes": [node.to_dict()], "edges": [edge.to_dict()]},
        contradictions=(contra.to_dict(),),
        timeline=(tline.to_dict(),),
    )
    inv = InvestigationResult(
        investigation_id="INV-1",
        report_sha256=sha256_json(rep.to_dict()),
        provenance=prov,
        correlated_report=rep,
        source_graph={"symbols": {}},
        impact_analysis={"affected_files": ["mod.py"]},
        semantic_verdicts=(verdict,),
        runtime_records=(rec,),
        runtime_comparison=None,
        mutation_results=(mut,),
        mutation_summary={"equivalent": 1},
        synthesized_tests=({"name": "test_gen"},),
        history_summary={"commits": 1},
        nodes=(node,),
        edges=(edge,),
        contradictions=(contra,),
        timeline=(tline,),
        classification_summary={"equivalent_refactor": 0},
        limitations=("AST-only default",),
    )

    assert inv.schema_version == "2.0.0"
    for contract in (node, edge, contra, tline, verdict, mut, rec, finding, rep, inv):
        d = contract.to_dict()
        dumped = json.dumps(d)
        reloaded = json.loads(dumped)
        assert reloaded == d

    assert inv.to_dict()["nodes"][0]["epistemic_status"] == "independently_verified"
    assert inv.to_dict()["nodes"][0]["payload"]["status"] == "DIFFERENT"
    assert inv.to_dict()["mutation_results"][0]["status"] == "equivalent"
