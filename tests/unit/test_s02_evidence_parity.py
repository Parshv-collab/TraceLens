"""S-02 cross-format evidence parity tests (JSON, HTML, PDF, SARIF)."""

from __future__ import annotations

import html as html_lib
import json
import re
import zlib
from pathlib import Path
from typing import Any

from tracelens.contracts import (
    CorrelatedFinding,
    CorrelatedReport,
    EpistemicStatus,
    EvidenceKind,
    InputOrigin,
    InvestigationResult,
    MutantStatus,
    MutationResult,
    MutationSite,
    ProvenanceManifest,
    ReplayOutcome,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.reporting.evidence_contract import finding_evidence_view
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.security import RedactionPolicy


def _extract_pdf_text_bytes(pdf_bytes: bytes) -> str:
    chunks: list[str] = []
    for match in re.finditer(rb"stream\r?\n", pdf_bytes):
        tail = pdf_bytes[match.end() :]
        try:
            chunks.append(zlib.decompressobj().decompress(tail).decode("latin-1", errors="replace"))
        except zlib.error:
            end = tail.find(b"endstream")
            if end != -1:
                chunks.append(tail[:end].decode("latin-1", errors="replace"))
    text_tokens = re.findall(r"\(((?:\\.|[^\\()])*)\)", "\n".join(chunks))
    cleaned = [
        token.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
        for token in text_tokens
    ]
    return " ".join(cleaned)


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text)


def _verdict(
    *,
    status: VerdictStatus,
    reason: str,
    old: str = "def default(x): return x",
    new: str = "def default(x): return x + 1",
    witness: dict[str, Any] | None = None,
    replay_inputs: dict[str, Any] | None = None,
    before: tuple[str | None, str | None] | None = None,
    after: tuple[str | None, str | None] | None = None,
    diverged: bool | None = None,
    error: str | None = None,
    contract_violated: bool | None = None,
    evidence_id: str | None = None,
    input_origin: InputOrigin | None = InputOrigin.EXPLICIT_CONTRACT,
) -> SemanticVerdict:
    replay = None
    if replay_inputs is not None or before is not None or after is not None or diverged is not None:
        old_exc = before[1] if before else None
        old_val = before[0] if before else None
        new_exc = after[1] if after else None
        new_val = after[0] if after else None
        replay = ReplayOutcome(
            inputs=replay_inputs or {},
            old_value_repr=old_val,
            old_exception=old_exc,
            new_value_repr=new_val,
            new_exception=new_exc,
            diverged=bool(diverged),
            error=error,
        )
    return SemanticVerdict(
        expr_old=old,
        expr_new=new,
        status=status,
        reason=reason,
        solver_backend="z3",
        verified_witness=witness,
        replay_outcome=replay,
        input_origin=input_origin,
        analysis_tier="tier2_sandboxed_diff",
        contract_violated=contract_violated,
        evidence_id=evidence_id,
    )


def _fixture(tmp_path: Path) -> tuple[InvestigationResult, list[dict[str, Any]]]:
    prov = ProvenanceManifest(
        schema_version="2.0",
        platform_version="0.1.0",
        timestamp_utc="2027-01-01T00:00:00Z",
        python_version="3.14.4",
        platform="linux",
        repo_root="/tmp/parity-repo",
        git_revision="abc123def456",
        config_sha256="1" * 64,
        input_sha256="2" * 64,
    )

    confirmed = _verdict(
        status=VerdictStatus.DIFFERENT,
        reason="confirmed_reason11",
        witness={"x": 100, "tag": "witnessok11"},
        replay_inputs={"x": 100, "tag": "inputok11"},
        before=("oldbad11", None),
        after=("newok11", None),
        diverged=True,
        contract_violated=True,
        evidence_id="EV-B-CONF",
    )
    likely = _verdict(
        status=VerdictStatus.DIFFERENT,
        reason="likely_reason22",
        witness={"x": 200, "tag": "witnessok22"},
        replay_inputs={"x": 200, "tag": "inputok22"},
        before=("oldbad22", None),
        after=("newok22", None),
        diverged=True,
        contract_violated=True,
        evidence_id="EV-B-LIKELY",
    )
    intended = _verdict(
        status=VerdictStatus.DIFFERENT,
        reason="intended_reason33",
        witness={"x": 300, "tag": "witnessok33"},
        replay_inputs={"x": 300, "tag": "inputok33"},
        before=("oldbad33", None),
        after=("newok33", None),
        diverged=True,
        contract_violated=False,
        evidence_id="EV-B-INTENDED",
    )
    unexplained = _verdict(
        status=VerdictStatus.DIFFERENT,
        reason="unexplained_reason44",
        witness={"x": 400, "tag": "witnessok44"},
        replay_inputs={"x": 400, "tag": "inputok44"},
        before=("oldbad44", None),
        after=("newok44", None),
        diverged=True,
        contract_violated=None,
        evidence_id="EV-B-UNEXPLAINED",
    )
    unsupported = _verdict(
        status=VerdictStatus.UNSUPPORTED,
        reason="unsupported_reason55",
        old="x = yield y",
        new="x = yield z",
        evidence_id="EV-B-UNSUPPORTED",
        input_origin=InputOrigin.UNEXECUTABLE,
    )
    unknown = _verdict(
        status=VerdictStatus.UNKNOWN,
        reason="unknown_reason66",
        old="def f(x): return complex(x)",
        new="def f(x): return complex(x) + 1",
        error="solver_timeout_66",
        evidence_id="EV-B-UNKNOWN",
    )

    mutation = MutationResult(
        site=MutationSite("pricing.py", 0, "cmp", None, 5, 5, "x > 100"),
        mut_src_segment="x >= 100",
        status=MutantStatus.SURVIVED,
        attributed_tests=(),
        explanation="mutexplain12",
        evidence_id="EV-D-01",
    )

    findings = (
        CorrelatedFinding(
            finding_id="SEM-CONF-01",
            evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
            title="Confirmed regression",
            summary="confirmed_summary11",
            file="pricing.py",
            lineno=1,
            semantic_verdict=confirmed,
            mutation_result=mutation,
            details={"severity": "high", "detailmark": "detailok11"},
            evidence_id="EV-B-CONF",
            epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
            confidence="high",
            related_evidence_ids=("EV-C-01",),
        ),
        CorrelatedFinding(
            finding_id="SEM-LIKELY-02",
            evidence_kind=EvidenceKind.RECOMMENDATION,
            title="Likely regression",
            summary="likely_summary22",
            file="pricing.py",
            lineno=2,
            semantic_verdict=likely,
            details={"severity": "medium"},
            evidence_id="EV-B-LIKELY",
            epistemic_status=EpistemicStatus.CORRELATED,
            confidence="medium",
            uncertainty_reasons=("no independent verification",),
        ),
        CorrelatedFinding(
            finding_id="SEM-INTENDED-03",
            evidence_kind=EvidenceKind.SOLVER_RESULT,
            title="Intentional change",
            summary="intended_summary33",
            file="pricing.py",
            lineno=3,
            semantic_verdict=intended,
            details={"severity": "info"},
            evidence_id="EV-B-INTENDED",
            epistemic_status=EpistemicStatus.SOLVER_DERIVED,
            confidence="high",
        ),
        CorrelatedFinding(
            finding_id="RUN-UNEXPLAINED-04",
            evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
            title="Unexplained behavioural change",
            summary="unexplained_summary44",
            file="pricing.py",
            lineno=4,
            semantic_verdict=unexplained,
            details={},
            evidence_id="EV-B-UNEXPLAINED",
            epistemic_status=EpistemicStatus.CORRELATED,
            confidence="low",
            uncertainty_reasons=("No intent contract available",),
        ),
        CorrelatedFinding(
            finding_id="SEM-UNSUPPORTED-05",
            evidence_kind=EvidenceKind.HYPOTHESIS,
            title="Unsupported analysis",
            summary="unsupported_summary55",
            file="async_mod.py",
            lineno=5,
            semantic_verdict=unsupported,
            details={},
            evidence_id="EV-B-UNSUPPORTED",
            epistemic_status=EpistemicStatus.UNKNOWN_UNSUPPORTED,
            confidence="low",
            uncertainty_reasons=("unsupported construct",),
        ),
        CorrelatedFinding(
            finding_id="SEM-UNKNOWN-06",
            evidence_kind=EvidenceKind.HYPOTHESIS,
            title="Unknown verdict",
            summary="unknown_summary66",
            file="complex_mod.py",
            lineno=6,
            semantic_verdict=unknown,
            details={},
            evidence_id="EV-B-UNKNOWN",
            epistemic_status=EpistemicStatus.UNKNOWN_UNSUPPORTED,
            confidence="low",
            uncertainty_reasons=("solver did not decide equivalence",),
        ),
        CorrelatedFinding(
            finding_id="HIST-07",
            evidence_kind=EvidenceKind.VERIFIED_OBSERVATION,
            title="Historical evidence",
            summary="historical_summary77",
            file="pricing.py",
            lineno=7,
            details={"history_ref": "histdetails77"},
            evidence_id="EV-E-07",
            epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
            confidence="high",
        ),
        CorrelatedFinding(
            finding_id="SEM-MISSING-08",
            evidence_kind=EvidenceKind.HYPOTHESIS,
            title="Missing or incomplete evidence",
            summary="missing_summary88",
            file="missing_mod.py",
            lineno=8,
            semantic_verdict=None,
            mutation_result=None,
            details={"missing_field": "semantic_verdict"},
            evidence_id="EV-F-08",
            epistemic_status=EpistemicStatus.HYPOTHESIS,
            confidence="low",
            uncertainty_reasons=("missing semantic evidence",),
        ),
    )

    nodes = [
        {
            "evidence_id": "EV-B-CONF",
            "department": "B",
            "kind": "semantic_verdict",
            "title": "Confirmed semantic difference",
            "summary": "guard changed",
            "file": "pricing.py",
            "lineno": 1,
            "epistemic_status": "solver_derived",
            "confidence": "high",
            "payload": {},
        },
        {
            "evidence_id": "EV-C-01",
            "department": "C",
            "kind": "runtime_record",
            "title": "Runtime observation",
            "summary": "caller output changed",
            "file": "api.py",
            "lineno": 3,
            "epistemic_status": "directly_observed",
            "confidence": "high",
            "payload": {},
        },
    ]
    edges = [
        {
            "edge_id": "EDGE-01",
            "source_id": "EV-B-CONF",
            "target_id": "EV-C-01",
            "relation": "corroborated_by",
            "justification": "same witness",
        }
    ]

    report = CorrelatedReport(
        report_sha256="3" * 64,
        provenance=prov,
        findings=findings,
        summary_metrics={"integrity_check": {"valid": True, "node_count": 2, "edge_count": 1, "issues": []}},
        limitations=("limitationmark99",),
        evidence_graph={"nodes": nodes, "edges": edges, "contradictions": [], "timeline": []},
    )

    intent_assessments = (
        {
            "classification": "POTENTIAL_UNINTENDED_REGRESSION",
            "file": "pricing.py",
            "symbol": "discount",
            "semantic_status": "DIFFERENT",
            "matched_req_ids": ["REQ-1"],
            "explanation": "intent_confirmed11",
            "satisfied_checks": [],
            "violated_checks": ["check_discount_boundary"],
            "conflicts": [],
            "evidence_ids": ["EV-B-CONF"],
        },
        {
            "classification": "REQUIREMENT_CONFLICT",
            "file": "pricing.py",
            "symbol": "refund",
            "semantic_status": "DIFFERENT",
            "matched_req_ids": ["REQ-2", "REQ-3"],
            "explanation": "intent_conflict22",
            "satisfied_checks": [],
            "violated_checks": [],
            "conflicts": ["conflict_note22"],
            "evidence_ids": ["EV-B-LIKELY"],
        },
        {
            "classification": "INTENDED_CHANGE",
            "file": "pricing.py",
            "symbol": "discount",
            "semantic_status": "DIFFERENT",
            "matched_req_ids": ["REQ-4"],
            "explanation": "intent_intended33",
            "satisfied_checks": ["intended_check33"],
            "violated_checks": [],
            "conflicts": [],
            "evidence_ids": ["EV-B-INTENDED"],
        },
        {
            "classification": "DIFFERENT_INTENT_UNKNOWN",
            "file": "pricing.py",
            "symbol": "discount",
            "semantic_status": "DIFFERENT",
            "matched_req_ids": [],
            "explanation": "intent_unknown44",
            "satisfied_checks": [],
            "violated_checks": [],
            "conflicts": [],
            "evidence_ids": ["EV-B-UNEXPLAINED"],
        },
        {
            "classification": "INCONCLUSIVE",
            "file": "complex_mod.py",
            "symbol": "complex_fn",
            "semantic_status": "UNKNOWN",
            "matched_req_ids": [],
            "explanation": "intent_inconclusive66",
            "satisfied_checks": [],
            "violated_checks": [],
            "conflicts": [],
            "evidence_ids": ["EV-B-UNKNOWN"],
        },
    )

    reproducers = (
        {
            "id": "REPRO-0001",
            "file": "pricing.py",
            "function": "discount",
            "verified_witness": {"x": 100, "tag": "repro_witness11"},
            "old_outcome": "oldbad11",
            "new_outcome": "newok11",
            "repro_script": "print('reproscript44')",
            "patch_suggestion": "--- a/pricing.py\n+++ b/pricing.py\n# patchmark55",
            "impacted_callers": ["quote"],
            "propagated_callers": [],
            "dependency_changes": [],
            "origin_commit": "abc123def456",
            "verification": {
                "executed": True,
                "demonstrated_difference": True,
                "demonstrated_contract_violation": True,
                "verified_regression": True,
                "detail": "verifiedmark66",
            },
        },
        {
            "id": "REPRO-0002",
            "file": "pricing.py",
            "function": "discount",
            "verified_witness": {"x": 200, "tag": "repro_witness22"},
            "old_outcome": "oldbad22",
            "new_outcome": "newok22",
            "repro_script": "print('reproscript88')",
            "patch_suggestion": "# patchmark88",
            "impacted_callers": [],
            "verification": {
                "executed": False,
                "demonstrated_difference": False,
                "demonstrated_contract_violation": False,
                "verified_regression": False,
                "detail": "execution_disabled_marker",
            },
        },
    )

    historical_validations = (
        {
            "commit_sha": "abc123def4567890",
            "parent_sha": "parent123456",
            "file_path": "pricing.py",
            "func_name": "discount",
            "classification": "VALIDATED_HISTORICAL_FIX",
            "intent_record": {
                "intent_kind": "BUG_FIX",
                "intent_explanation": "histintent33",
                "confidence": "high",
            },
            "reproducer_inputs": {"price": 100, "tag": "histin77"},
            "repro_script": "print('histscript55')",
            "pre_fix_observations": [
                {
                    "revision_sha": "parent123456",
                    "inputs": {"price": 100},
                    "ok": True,
                    "return_repr": "histpre77",
                    "exception_type": None,
                    "exception_msg": None,
                    "stdout": "",
                    "stderr": "",
                    "executed": True,
                }
            ],
            "post_fix_observations": [
                {
                    "revision_sha": "abc123def4567890",
                    "inputs": {"price": 100},
                    "ok": True,
                    "return_repr": "histpost88",
                    "exception_type": None,
                    "exception_msg": None,
                    "stdout": "",
                    "stderr": "",
                    "executed": True,
                }
            ],
            "unaffected_observations": [{"price": 50}],
            "contract_violated": True,
            "additional_behavioural_changes": ["extrachange44"],
            "checked_unaffected_count": 1,
            "history_complete": True,
            "missing_objects": [],
            "limitations": ["histlim33"],
            "evidence_summary": "historical_summary77",
        },
        {
            "commit_sha": "def456abc789",
            "parent_sha": "",
            "file_path": "pricing.py",
            "func_name": "discount",
            "classification": "HISTORICAL_ANALYSIS_UNSUPPORTED",
            "intent_record": {
                "intent_kind": "UNKNOWN_INTENT",
                "intent_explanation": "Not established.",
                "confidence": "low",
            },
            "reproducer_inputs": None,
            "repro_script": "",
            "pre_fix_observations": [],
            "post_fix_observations": [],
            "unaffected_observations": [],
            "contract_violated": None,
            "additional_behavioural_changes": [],
            "checked_unaffected_count": 0,
            "history_complete": False,
            "missing_objects": ["base_commit"],
            "limitations": ["Execution disabled for history check"],
            "evidence_summary": "historical_unsupported_summary",
        },
    )

    synthesized_tests = (
        {
            "name": "test_discount_guard",
            "file": "tests/test_pricing.py",
            "lineno": 1,
            "code": "assert discount(100) == 90  # synthcode77",
            "verified_kills_mutant": True,
            "verified_passes_original": False,
        },
        {
            "name": "test_generated_only",
            "file": "tests/test_pricing.py",
            "lineno": 8,
            "code": "assert discount(5) == 5  # synthcode88",
            "verified_kills_mutant": False,
            "verified_passes_original": True,
        },
    )

    root_cause_groups = (
        {
            "group_id": "RCG-01",
            "root_file": "pricing.py",
            "root_symbol": "discount",
            "root_lineno": 1,
            "severity": "high",
            "regression_classification": "POTENTIAL_UNINTENDED_REGRESSION",
            "what_changed": "discount guard boundary changed",
            "affected_modules": ["pricing"],
            "public_apis_impacted": [
                {"caller_symbol": "quote", "public_api_confidence": "high"}
            ],
            "affected_callers": [
                {
                    "caller_symbol": "quote",
                    "caller_file": "api.py",
                    "caller_lineno": 2,
                    "hop_distance": 1,
                    "relationship": "ACTUAL_INVOCATION",
                    "propagation_status": "EXPERIMENTALLY_OBSERVED",
                    "inversion_status": "not_attempted",
                    "expected_outcome": "oldbad11",
                    "observed_outcome": "newok11",
                }
            ],
            "uncertainties": ["caller uncertainty 77"],
        },
    )

    investigation = InvestigationResult(
        investigation_id="INV-PARITY",
        report_sha256=report.report_sha256,
        provenance=prov,
        correlated_report=report,
        limitations=("limitationmark99", "investigation_limitation88"),
        intent_assessments=intent_assessments,
        reproducers=reproducers,
        historical_validations=historical_validations,
        synthesized_tests=synthesized_tests,
        root_cause_groups=root_cause_groups,
    )
    policy = RedactionPolicy()
    canonical = [finding_evidence_view(f, policy) for f in report.findings]
    return investigation, canonical


def test_s02_cross_format_evidence_parity(tmp_path: Path) -> None:
    investigation, canonical = _fixture(tmp_path)
    report = investigation.correlated_report

    # 1. JSON source object: all eight cases exist with their true statuses.
    json_obj = investigation.to_dict()
    json_findings = {f["finding_id"]: f for f in json_obj["correlated_report"]["findings"]}
    assert set(json_findings) == {
        "SEM-CONF-01",
        "SEM-LIKELY-02",
        "SEM-INTENDED-03",
        "RUN-UNEXPLAINED-04",
        "SEM-UNSUPPORTED-05",
        "SEM-UNKNOWN-06",
        "HIST-07",
        "SEM-MISSING-08",
    }
    assert json_findings["SEM-CONF-01"]["semantic_verdict"]["status"] == "DIFFERENT"
    assert json_findings["SEM-CONF-01"]["semantic_verdict"]["replay_outcome"]["inputs"]["tag"] == "inputok11"
    assert json_findings["SEM-UNSUPPORTED-05"]["semantic_verdict"]["verified_witness"] is None
    assert json_findings["SEM-UNSUPPORTED-05"]["semantic_verdict"]["replay_outcome"] is None
    assert json_findings["SEM-UNKNOWN-06"]["semantic_verdict"]["status"] == "UNKNOWN"
    assert json_findings["SEM-MISSING-08"]["semantic_verdict"] is None
    assert json_findings["HIST-07"]["details"]["history_ref"] == "histdetails77"
    assert len(json_obj["intent_assessments"]) == 5
    assert len(json_obj["historical_validations"]) == 2
    assert len(json_obj["reproducers"]) == 2
    assert len(json_obj["synthesized_tests"]) == 2

    # 2. HTML: valid document, canonical JSON per finding, all evidence sections.
    html_text = render_html_report(report, investigation=investigation)
    assert html_text.startswith("<!DOCTYPE html>")
    html_plain = html_lib.unescape(html_text)
    for ev in canonical:
        expected_json = json.dumps(ev, ensure_ascii=True, sort_keys=True, default=str)
        assert expected_json in html_plain
        assert f'data-finding-id="{ev["finding_id"]}"' in html_text
    for token in (
        "Reproducers & Independent Verification",
        "Historical Bug Validation (Stage 5)",
        "Intent-Aware Classification",
        "Stage 5 Historical Technical Appendix",
        "Reproducer and proposed-fix technical appendix",
        "Intent technical appendix (all assessments)",
        "limitationmark99",
        "investigation_limitation88",
        "intent_confirmed11",
        "conflict_note22",
        "intended_check33",
        "intent_unknown44",
        "intent_inconclusive66",
        "patchmark55",
        "patchmark88",
        "synthcode77",
        "histscript55",
        "histpost88",
        "verifiedmark66",
        "execution_disabled_marker",
    ):
        assert token in html_plain
    for ev in canonical:
        if ev["semantic"] is not None:
            assert ev["semantic"]["status"] in html_plain
            assert ev["semantic"]["reason"] in html_plain
        else:
            assert ev["finding_id"] in html_plain

    # 3. PDF: parseable file, readable main report plus technical appendices.
    pdf_path = tmp_path / "parity_report.pdf"
    render_pdf_report(report, str(pdf_path), investigation=investigation)
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    pdf_text = _extract_pdf_text_bytes(pdf_bytes)
    pdf_compact = _compact(pdf_text)
    for token in (
        "Findings Technical Appendix",
        "Stage 5 Technical Appendix",
        "Reproducer & Proposed-Fix Technical Appendix",
        "Intent Classification Technical Appendix",
        "limitationmark99",
        "investigation_limitation88",
        "intent_confirmed11",
        "conflict_note22",
        "intended_check33",
        "intent_unknown44",
        "intent_inconclusive66",
        "patchmark55",
        "patchmark88",
        "synthcode77",
        "histscript55",
        "histpost88",
        "verifiedmark66",
        "execution_disabled_marker",
        "witnessok11",
        "inputok11",
        "oldbad11",
        "newok11",
        "confirmed_reason11",
        "likely_reason22",
        "intended_reason33",
        "unexplained_reason44",
        "unsupported_reason55",
        "unknown_reason66",
        "mutexplain12",
        "detailok11",
        "VALIDATED_HISTORICAL_FIX",
        "HISTORICAL_ANALYSIS_UNSUPPORTED",
        "not_evaluated",
        "evaluated",
        "unsupported construct",
        "missing semantic evidence",
    ):
        assert _compact(token) in pdf_compact, f"PDF missing {token}"
    # Unsupported findings must not gain a fake witness or replay assertion in PDF.
    assert "unsupported_reason55" in pdf_text
    assert "unknown_reason66" in pdf_text

    # 4. SARIF: valid structure and same underlying evidence.
    sarif = render_sarif(report, investigation=investigation)
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "TraceLens"
    assert json.loads(json.dumps(sarif)) == sarif

    results_by_id = {r["properties"]["findingId"]: r for r in run["results"] if "findingId" in r["properties"]}
    assert set(results_by_id) == {ev["finding_id"] for ev in canonical}
    for ev in canonical:
        props = results_by_id[ev["finding_id"]]["properties"]
        assert props["evidenceKind"] == ev["evidence_kind"]
        assert props["epistemicStatus"] == ev["epistemic_status"]
        assert props["confidence"] == ev["confidence"]
        assert props["details"] == ev["details"]
        assert props["uncertaintyReasons"] == ev["uncertainty_reasons"]
        assert props["relatedEvidenceIds"] == ev["related_evidence_ids"]
        if ev["severity"] is not None:
            assert props.get("severity") == ev["severity"]
        else:
            assert "severity" not in props
        if ev["semantic"] is not None:
            sigma = ev["semantic"]
            assert props["semanticStatus"] == sigma["status"]
            assert props["semanticReason"] == sigma["reason"]
            assert props["solverBackend"] == sigma["solver_backend"]
            assert props["analysisTier"] == sigma["analysis_tier"]
            assert props["inputOrigin"] == sigma["input_origin"]
            assert props["contractViolated"] == sigma["contract_violated"]
            assert props["verifiedWitness"] == sigma["verified_witness"]
            assert props["reproducerInputs"] == sigma["reproducer_inputs"]
            assert props["beforeObservation"] == sigma["before_observation"]
            assert props["afterObservation"] == sigma["after_observation"]
            assert props["replayDiverged"] == sigma["replay_diverged"]
            assert props["replayError"] == sigma["replay_error"]
            assert props["semanticTechnicalRecord"]["status"] == sigma["status"]
        else:
            for key in (
                "semanticStatus",
                "semanticReason",
                "analysisTier",
                "inputOrigin",
                "contractViolated",
                "verifiedWitness",
                "reproducerInputs",
                "beforeObservation",
                "afterObservation",
            ):
                assert key not in props
        if ev["mutation"] is not None:
            assert props["mutation"]["status"] == "survived"
            assert props["mutation"]["explanation"] == "mutexplain12"
        else:
            assert "mutation" not in props

    # Linked provenance becomes SARIF relatedLocations where node location exists.
    conf_result = results_by_id["SEM-CONF-01"]
    assert conf_result["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "api.py"
    assert "same witness" in json.dumps(run)

    inv_props = run["invocations"][0]["properties"]
    assert inv_props["limitations"] == ["limitationmark99", "investigation_limitation88"]
    intent_classes = {ia["classification"] for ia in inv_props["intentAssessments"]}
    assert intent_classes == {
        "POTENTIAL_UNINTENDED_REGRESSION",
        "REQUIREMENT_CONFLICT",
        "INTENDED_CHANGE",
        "DIFFERENT_INTENT_UNKNOWN",
        "INCONCLUSIVE",
    }
    assert len(inv_props["intentAssessments"]) == 5
    assert {h["classification"] for h in inv_props["historicalValidations"]} == {
        "VALIDATED_HISTORICAL_FIX",
        "HISTORICAL_ANALYSIS_UNSUPPORTED",
    }
    hist_ok = next(
        h for h in inv_props["historicalValidations"] if h["classification"] == "VALIDATED_HISTORICAL_FIX"
    )
    assert hist_ok["reproducerInputs"]["tag"] == "histin77"
    assert hist_ok["reproScript"] == "print('histscript55')"
    assert hist_ok["preFixObservations"][0]["return_repr"] == "histpre77"
    assert hist_ok["postFixObservations"][0]["return_repr"] == "histpost88"
    assert hist_ok["contractViolated"] is True
    assert hist_ok["unaffectedObservations"] == [{"price": 50}]
    assert hist_ok["additionalBehaviouralChanges"] == ["extrachange44"]
    assert hist_ok["limitations"] == ["histlim33"]
    hist_unsupported = next(
        h for h in inv_props["historicalValidations"] if h["classification"] == "HISTORICAL_ANALYSIS_UNSUPPORTED"
    )
    assert hist_unsupported["reproducerInputs"] is None
    assert hist_unsupported["contractViolated"] is None
    assert hist_unsupported["historyComplete"] is False
    assert hist_unsupported["missingObjects"] == ["base_commit"]

    repro_by_id = {r["id"]: r for r in inv_props["reproducerVerifications"]}
    assert repro_by_id["REPRO-0001"]["verification_status"] == "evaluated"
    assert repro_by_id["REPRO-0001"]["patch_suggestion"].startswith("--- a/pricing.py")
    assert repro_by_id["REPRO-0002"]["verification_status"] == "not_evaluated"
    assert repro_by_id["REPRO-0002"]["executed"] is False

    synth_by_name = {t["name"]: t for t in inv_props["synthesizedTests"]}
    assert synth_by_name["test_discount_guard"]["verified_kills_mutant"] is True
    assert synth_by_name["test_generated_only"]["verified_passes_original"] is True
    assert inv_props["rootCauseGroups"][0]["group_id"] == "RCG-01"

    # 5. Classification/status consistency across all formats and JSON.
    html_plain_compact = _compact(html_plain)
    for cls_name in intent_classes:
        assert _compact(cls_name) in pdf_compact
        assert _compact(cls_name) in html_plain_compact
    for token in (
        "DIFFERENT",
        "UNSUPPORTED",
        "UNKNOWN",
        "unsupported_reason55",
        "unknown_reason66",
        "missing semantic evidence",
    ):
        assert _compact(token) in pdf_compact
        assert _compact(token) in html_plain_compact
    # Missing semantic evidence remains missing in HTML/PDF/SARIF, not invented.
    assert "SEM-MISSING-08" in html_plain
    assert "SEM-MISSING-08" in pdf_text
    assert "semanticStatus" not in results_by_id["SEM-MISSING-08"]["properties"]
    # Intent result count: only regression/conflict assessments emit SARIF results.
    intent_results = [r for r in run["results"] if r["ruleId"] == "INTENT"]
    assert {r["properties"]["classification"] for r in intent_results} == {
        "POTENTIAL_UNINTENDED_REGRESSION",
        "REQUIREMENT_CONFLICT",
    }
