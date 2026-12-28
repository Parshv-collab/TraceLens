"""Comprehensive black-box unit, security, and CLI integration tests for Stage 1 (M1)."""

from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import zlib

import pytest

from tracelens.capsule import export_capsule, replay_capsule, verify_capsule
from tracelens.cli import main as cli_main
from tracelens.contracts import (
    CAPSULE_SCHEMA_VERSION,
    INVESTIGATION_SCHEMA_VERSION,
    SCHEMA_VERSION,
    ChangeIntentContract,
    Contradiction,
    CorrelatedFinding,
    CorrelatedReport,
    DomainAssumption,
    EpistemicStatus,
    EvidenceEdge,
    EvidenceKind,
    EvidenceNode,
    IntentClassification,
    IntentRequirement,
    InvestigationResult,
    ReplayOutcome,
    SemanticVerdict,
    TimelineEntry,
    VerdictStatus,
)
from tracelens.correlation import (
    IntegrityCheckResult,
    build_correlated_report,
    trace_finding_provenance,
    verify_evidence_integrity,
)
from tracelens.intent import evaluate_intent, load_intent_contract
from tracelens.intent.evaluator import _check_postcondition, _matches_req
from tracelens.investigate import run_investigation
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.security import build_provenance, sha256_json


def _get_investigation_result_from_dict():
    import tracelens.contracts as contracts_mod
    import tracelens.investigate as inv_mod

    fn = getattr(contracts_mod, "investigation_result_from_dict", None) or getattr(
        inv_mod, "investigation_result_from_dict", None
    )
    if fn is None:
        raise ImportError("investigation_result_from_dict not found in contracts or investigate")
    return fn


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


def _make_sample_report(
    tmp_path: pathlib.Path,
    *,
    nodes: tuple[EvidenceNode, ...],
    edges: tuple[EvidenceEdge, ...],
    findings: tuple[CorrelatedFinding, ...],
    contradictions: tuple[Contradiction, ...] = (),
    timeline: tuple[TimelineEntry, ...] = (),
) -> CorrelatedReport:
    prov = build_provenance(str(tmp_path), {"test": True}, {"in": 1})
    return CorrelatedReport(
        report_sha256="deadbeef",
        provenance=prov,
        findings=findings,
        summary_metrics={"total_findings": len(findings)},
        limitations=("AST-only test fixture",),
        schema_version=SCHEMA_VERSION,
        evidence_graph={
            "nodes": [n.to_dict() for n in nodes],
            "edges": [e.to_dict() for e in edges],
            "contradictions": [c.to_dict() for c in contradictions],
            "timeline": [t.to_dict() for t in timeline],
        },
        contradictions=tuple(c.to_dict() for c in contradictions),
        timeline=tuple(t.to_dict() for t in timeline),
    )


def _make_sample_verdict(
    *,
    expr_old: str = "x >= 10",
    expr_new: str = "x > 10",
    status: VerdictStatus = VerdictStatus.DIFFERENT,
    witness: dict | None = None,
    old_repr: str | None = "True",
    new_repr: str | None = "False",
    new_exception: str | None = None,
    diverged: bool = True,
    evidence_id: str | None = "EV-B-1",
    allow_str_container: bool = False,
) -> SemanticVerdict:
    ro = (
        ReplayOutcome(
            inputs=dict(witness),
            old_value_repr=old_repr,
            new_value_repr=new_repr,
            new_exception=new_exception,
            diverged=diverged,
        )
        if witness is not None
        else None
    )
    return SemanticVerdict(
        expr_old=expr_old,
        expr_new=expr_new,
        status=status,
        reason="unit fixture",
        assumptions=DomainAssumption(allow_str_container=allow_str_container),
        solver_backend="z3" if status in (VerdictStatus.EQUIVALENT, VerdictStatus.DIFFERENT) else "none",
        verified_witness=witness,
        replay_outcome=ro,
        evidence_id=evidence_id,
    )


def _make_repo_with_diff(tmp_path: pathlib.Path, name: str = "repo") -> tuple[pathlib.Path, str, str]:
    repo = tmp_path / name
    repo.mkdir()
    _init_git_repo(repo)
    (repo / "pricing.py").write_text(
        "def fee(amount):\n"
        "    if amount >= 100:\n"
        "        return 0\n"
        "    return 15\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests" / "test_pricing.py").write_text(
        "from pricing import fee\n"
        "def test_fee_basic():\n"
        "    assert fee(50) == 15\n"
        "    assert fee(200) == 0\n",
        encoding="utf-8",
    )
    c1 = _git_commit(repo, "c1: baseline")

    (repo / "pricing.py").write_text(
        "def fee(amount):\n"
        "    if amount > 100:\n"
        "        return 0\n"
        "    return 15\n",
        encoding="utf-8",
    )
    c2 = _git_commit(repo, "c2: threshold change")
    return repo, c1, c2


# =============================================================================
# 1. correlation/integrity.py
# =============================================================================


def test_integrity_valid_graph_and_non_node_context_edge_refs(tmp_path):
    n1 = EvidenceNode("EV-A-1", "A", EpistemicStatus.DIRECTLY_OBSERVED, "source_file", "File", "pricing.py", file="pricing.py")
    n2 = EvidenceNode("EV-B-1", "B", EpistemicStatus.INDEPENDENTLY_VERIFIED, "semantic_verdict", "Verdict", "fee changed", file="pricing.py", symbol="fee")
    e1 = EvidenceEdge("EDGE-1", "EV-A-1", "EV-B-1", "models", "Source defines fee", ("pricing.py", "fee", "EV-A-1"))
    c1 = Contradiction("CONTRA-1", ("EV-A-1", "EV-B-1"), "mismatch", "Example contradiction")
    t1 = TimelineEntry(1, None, None, "B", "verdict", "Semantic check", ("EV-B-1",))
    f1 = CorrelatedFinding(
        "SEM-0001",
        EvidenceKind.VERIFIED_OBSERVATION,
        "Verified",
        "Witness found",
        evidence_id="EV-B-1",
        epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
        related_evidence_ids=("EV-A-1",),
    )
    f_contra = CorrelatedFinding(
        "CONTRA-0001",
        EvidenceKind.HYPOTHESIS,
        "Contradiction",
        "Mismatch",
        evidence_id="CONTRA-1",
        epistemic_status=EpistemicStatus.CORRELATED,
        related_evidence_ids=("EV-A-1", "EV-B-1"),
    )
    report = _make_sample_report(
        tmp_path,
        nodes=(n1, n2),
        edges=(e1,),
        findings=(f1, f_contra),
        contradictions=(c1,),
        timeline=(t1,),
    )

    res = verify_evidence_integrity(report)
    assert isinstance(res, IntegrityCheckResult)
    assert res.valid is True
    assert res.node_count == 2
    assert res.edge_count == 1
    assert res.dangling_edges == ()
    assert res.unreferenced_findings == ()
    assert res.issues == ()


@pytest.mark.parametrize(
    "case",
    [
        "dangling_edge_node",
        "dangling_edge_ev_ref",
        "empty_edge_justification",
        "duplicate_node_id",
        "duplicate_edge_id",
        "dangling_finding_evidence_id",
        "dangling_finding_related_id",
        "dangling_contradiction_id",
        "dangling_timeline_id",
        "unreferenced_derived_finding",
    ],
)
def test_integrity_detects_dangling_duplicates_and_empty_justifications(tmp_path, case):
    n1 = EvidenceNode("EV-A-1", "A", EpistemicStatus.DIRECTLY_OBSERVED, "source_file", "F1", "s1")
    n2 = EvidenceNode("EV-B-1", "B", EpistemicStatus.INDEPENDENTLY_VERIFIED, "semantic_verdict", "F2", "s2")
    nodes = (n1, n2)
    edges = (EvidenceEdge("EDGE-1", "EV-A-1", "EV-B-1", "models", "valid justification", ("EV-A-1",)),)
    findings = (
        CorrelatedFinding(
            "SEM-0001",
            EvidenceKind.VERIFIED_OBSERVATION,
            "Ok",
            "Ok",
            evidence_id="EV-B-1",
            epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
            related_evidence_ids=("EV-A-1",),
        ),
    )
    contradictions: tuple[Contradiction, ...] = ()
    timeline: tuple[TimelineEntry, ...] = ()

    if case == "dangling_edge_node":
        edges = (EvidenceEdge("EDGE-BAD", "EV-A-1", "EV-MISSING", "models", "missing target", ("EV-A-1",)),)
    elif case == "dangling_edge_ev_ref":
        edges = (EvidenceEdge("EDGE-REF", "EV-A-1", "EV-B-1", "models", "bad ev ref", ("EV-NOPE",)),)
    elif case == "empty_edge_justification":
        edges = (EvidenceEdge("EDGE-EMPTY", "EV-A-1", "EV-B-1", "models", "   ", ("EV-A-1",)),)
    elif case == "duplicate_node_id":
        nodes = (n1, n1, n2)
    elif case == "duplicate_edge_id":
        e_dup = EvidenceEdge("EDGE-1", "EV-B-1", "EV-A-1", "supports", "dup edge id", ("EV-B-1",))
        edges = (edges[0], e_dup)
    elif case == "dangling_finding_evidence_id":
        findings = (
            CorrelatedFinding(
                "SEM-0001",
                EvidenceKind.VERIFIED_OBSERVATION,
                "Bad",
                "Bad",
                evidence_id="EV-GHOST",
                epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
                related_evidence_ids=("EV-A-1",),
            ),
        )
    elif case == "dangling_finding_related_id":
        findings = (
            CorrelatedFinding(
                "SEM-0001",
                EvidenceKind.VERIFIED_OBSERVATION,
                "Bad",
                "Bad",
                evidence_id="EV-B-1",
                epistemic_status=EpistemicStatus.INDEPENDENTLY_VERIFIED,
                related_evidence_ids=("EV-GHOST",),
            ),
        )
    elif case == "dangling_contradiction_id":
        contradictions = (Contradiction("CONTRA-1", ("EV-A-1", "EV-GHOST"), "cat", "bad contra"),)
    elif case == "dangling_timeline_id":
        timeline = (TimelineEntry(1, None, None, "B", "ev", "bad timeline", ("EV-GHOST",)),)
    elif case == "unreferenced_derived_finding":
        findings = (
            CorrelatedFinding(
                "SEM-0001",
                EvidenceKind.VERIFIED_OBSERVATION,
                "Unref",
                "No refs",
                evidence_id=None,
                epistemic_status=EpistemicStatus.CORRELATED,
                related_evidence_ids=(),
            ),
        )

    report = _make_sample_report(
        tmp_path,
        nodes=nodes,
        edges=edges,
        findings=findings,
        contradictions=contradictions,
        timeline=timeline,
    )
    res = verify_evidence_integrity(report)
    assert res.valid is False
    assert len(res.issues) >= 1
    if case == "dangling_edge_node":
        assert "EDGE-BAD" in res.dangling_edges
    if case == "unreferenced_derived_finding":
        assert "SEM-0001" in res.unreferenced_findings


def test_integrity_handles_malformed_correlated_report_dict_cleanly(tmp_path):
    prov = build_provenance(str(tmp_path))
    bad_report = CorrelatedReport(
        report_sha256="abc",
        provenance=prov,
        findings=(),
        evidence_graph={
            "nodes": [
                {
                    "evidence_id": "EV-1",
                    "department": "B",
                    "epistemic_status": "NOT_A_REAL_STATUS",
                    "kind": "semantic_verdict",
                    "title": "Bad status",
                    "summary": "bad",
                },
                {"department": "A"},  # Missing required keys like evidence_id/epistemic_status
            ],
            "edges": [{"edge_id": "EDGE-1"}],  # Missing source_id/target_id/etc.
        },
    )
    res = verify_evidence_integrity(bad_report)
    assert res.valid is False
    assert len(res.issues) >= 1


def test_trace_finding_provenance_navigation():
    nodes = (
        EvidenceNode("EV-A-1", "A", EpistemicStatus.DIRECTLY_OBSERVED, "source_file", "File", "s"),
        EvidenceNode("EV-B-1", "B", EpistemicStatus.INDEPENDENTLY_VERIFIED, "semantic_verdict", "Sem", "s"),
        EvidenceNode("EV-D-1", "D", EpistemicStatus.RECOMMENDATION, "mutation_result", "Mut", "s"),
        EvidenceNode("EV-F-1", "F", EpistemicStatus.CORRELATED, "intent_assessment", "Intent", "s"),
    )
    edges = (
        EvidenceEdge("E-1", "EV-A-1", "EV-B-1", "models", "file->sem", ("EV-A-1",)),
        EvidenceEdge("E-2", "EV-B-1", "EV-D-1", "tests", "sem->mut", ("EV-B-1",)),
        EvidenceEdge("E-3", "EV-B-1", "EV-F-1", "assesses", "sem->intent", ("EV-B-1",)),
    )
    prov_trace = trace_finding_provenance(nodes, edges, "EV-B-1")
    assert prov_trace["root"]["evidence_id"] == "EV-B-1"
    assert [n["evidence_id"] for n in prov_trace["upstream_nodes"]] == ["EV-A-1"]
    assert {n["evidence_id"] for n in prov_trace["downstream_nodes"]} == {"EV-D-1", "EV-F-1"}
    assert {e["edge_id"] for e in prov_trace["related_edges"]} == {"E-1", "E-2", "E-3"}


def test_integrity_integration_in_correlated_report_and_investigation(tmp_path):
    repo, c1, c2 = _make_repo_with_diff(tmp_path, "integrity_repo")
    v = _make_sample_verdict(witness={"amount": 100})
    rep1 = build_correlated_report(
        str(repo),
        semantic_verdicts=[v],
        semantic_metadata=[{"file": "pricing.py", "symbol": "fee", "lineno": 1}],
    )
    rep2 = build_correlated_report(
        str(repo),
        semantic_verdicts=[v],
        semantic_metadata=[{"file": "pricing.py", "symbol": "fee", "lineno": 1}],
    )
    ic = rep1.summary_metrics.get("integrity_check")
    assert isinstance(ic, dict)
    assert ic["valid"] is True
    assert ic["dangling_edges"] == []
    assert ic["unreferenced_findings"] == []

    # Verify integrity_check node is present in evidence graph and report_sha256 is stable across runs
    # (when provenance timestamp differs, report_sha256 includes provenance, so verify hash matches body)
    assert any(n.get("kind") == "integrity_check" and n.get("department") == "F" for n in rep1.evidence_graph.get("nodes", []))
    assert verify_evidence_integrity(rep1).valid is True
    assert rep1.summary_metrics["integrity_check"] == rep2.summary_metrics["integrity_check"]
    expected_sha = sha256_json(
        {
            "provenance": rep1.provenance.to_dict(),
            "findings": [f.to_dict() for f in rep1.findings],
            "summary_metrics": rep1.summary_metrics,
            "limitations": rep1.limitations,
            "evidence_graph": rep1.evidence_graph,
            "contradictions": rep1.contradictions,
            "timeline": rep1.timeline,
        }
    )
    assert rep1.report_sha256 == expected_sha

    inv = run_investigation(str(repo), base_rev=c1, head_rev=c2, read_only=True)
    assert inv.report_sha256 == inv.correlated_report.report_sha256
    assert inv.correlated_report.summary_metrics["integrity_check"]["valid"] is True
    assert any(n.kind == "integrity_check" and n.epistemic_status == EpistemicStatus.INDEPENDENTLY_VERIFIED for n in inv.nodes)
    assert verify_evidence_integrity(inv).valid is True


# =============================================================================
# 2. intent/loader.py & intent/evaluator.py
# =============================================================================


def test_intent_loader_json_and_multiblock_markdown(tmp_path):
    json_path = tmp_path / "contract.json"
    json_path.write_text(
        json.dumps(
            {
                "contract_id": "PR-42",
                "title": "Pricing contract",
                "requirements": [
                    {
                        "req_id": "REQ-1",
                        "description": "Free shipping threshold updated",
                        "target_file": "pricing.py",
                        "target_symbol": "fee",
                        "expected_change": True,
                        "postcondition_expr": "result >= 0",
                        "expected_examples": [{"inputs": {"amount": 100}, "expected": 15}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    c_json = load_intent_contract(str(json_path))
    assert c_json.contract_id == "PR-42"
    assert len(c_json.requirements) == 1
    assert c_json.requirements[0].req_id == "REQ-1"
    assert c_json.requirements[0].expected_examples == ({"inputs": {"amount": 100}, "expected": 15},)

    # Markdown with an earlier unrelated JSON block followed by the real contract block
    md_path = tmp_path / "PR_SPEC.md"
    md_path.write_text(
        "# PR Spec\n\n"
        "Config sample:\n"
        "```json\n"
        "{\"env\": \"staging\", \"retries\": 3}\n"
        "```\n\n"
        "Intent Contract:\n"
        "```json\n"
        "{\n"
        "  \"contract_id\": \"MD-101\",\n"
        "  \"title\": \"Markdown Contract\",\n"
        "  \"requirements\": [\n"
        "    {\"req_id\": \"REQ-MD\", \"description\": \"Preserve legacy\", \"expected_change\": false}\n"
        "  ]\n"
        "}\n"
        "```\n",
        encoding="utf-8",
    )
    c_md = load_intent_contract(str(md_path))
    assert c_md.contract_id == "MD-101"
    assert c_md.requirements[0].req_id == "REQ-MD"
    assert c_md.requirements[0].expected_change is False


@pytest.mark.parametrize(
    "bad_path",
    [
        "contract\x00.json",
        "contract\n.json",
        "contract\x07.md",
    ],
)
def test_intent_loader_rejects_nul_and_control_bytes(bad_path):
    with pytest.raises(ValueError):
        load_intent_contract(bad_path)


@pytest.mark.parametrize(
    "filename,content",
    [
        ("list_root.json", "[1, 2, 3]"),
        ("bad_reqs.json", '{"contract_id": "X", "requirements": "not-a-list"}'),
        ("missing_req_id.json", '{"contract_id": "X", "requirements": [{"description": "no id"}]}'),
        ("empty_req_id.json", '{"contract_id": "X", "requirements": [{"req_id": "  "}]}'),
        ("no_block.md", "# Just markdown\nNo json block here.\n"),
        ("irrelevant_block.md", "```json\n{\"hello\": \"world\"}\n```\n"),
    ],
)
def test_intent_loader_schema_validation(tmp_path, filename, content):
    p = tmp_path / filename
    p.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError):
        load_intent_contract(str(p))


def test_matches_req_normalization_and_none_file_guard():
    req_with_file = IntentRequirement(
        req_id="R1",
        description="check method",
        target_file="./pkg\\service.py",
        target_symbol="OrderService.place_order()",
    )
    # Must NOT match when target_file is specified and file_path is None
    assert _matches_req(req_with_file, None, "OrderService.place_order") is False
    # Normalizes ./ and \ and pkg.mod:Class.method vs Class.method and trailing ()
    assert _matches_req(req_with_file, "pkg/service.py", "pkg.service:OrderService.place_order") is True
    assert _matches_req(req_with_file, "./pkg/service.py", "OrderService.place_order()") is True
    assert _matches_req(req_with_file, "other.py", "OrderService.place_order") is False


def test_evaluate_intent_classifications_examples_and_postconditions():
    contract = ChangeIntentContract(
        contract_id="C-1",
        title="Test Contract",
        requirements=(
            IntentRequirement(
                req_id="REQ-INTENDED",
                description="Intended change with postcondition & example",
                target_file="a.py",
                target_symbol="fn_ok",
                expected_change=True,
                postcondition_expr="len(result) > 0",
                expected_examples=({"inputs": {"s": "abc"}, "expected": "ABC"},),
            ),
            IntentRequirement(
                req_id="REQ-PRESERVE",
                description="Must remain equivalent",
                target_file="a.py",
                target_symbol="fn_reg",
                expected_change=False,
            ),
            IntentRequirement(
                req_id="REQ-CONFLICT-1",
                description="Should change",
                target_file="a.py",
                target_symbol="fn_conf",
                expected_change=True,
            ),
            IntentRequirement(
                req_id="REQ-CONFLICT-2",
                description="Must not change",
                target_file="a.py",
                target_symbol="fn_conf",
                expected_change=False,
            ),
            IntentRequirement(
                req_id="REQ-NOWITNESS-POST",
                description="Postcondition only without expected_change=True",
                target_file="a.py",
                target_symbol="fn_nowit",
                expected_change=None,
                postcondition_expr="result > 0",
            ),
            IntentRequirement(
                req_id="REQ-BAD-EX",
                description="Example mismatch causes regression",
                target_file="a.py",
                target_symbol="fn_bad_ex",
                expected_change=True,
                expected_examples=({"inputs": {"x": 5}, "expected": 99},),
            ),
        ),
    )

    v_ok = _make_sample_verdict(
        expr_old="s.lower()",
        expr_new="s.upper()",
        status=VerdictStatus.DIFFERENT,
        witness={"s": "abc"},
        old_repr="'abc'",
        new_repr="'ABC'",
        evidence_id="EV-B-OK",
    )
    v_reg = _make_sample_verdict(witness={"x": 10}, evidence_id="EV-B-REG")
    v_conf = _make_sample_verdict(witness={"x": 1}, evidence_id="EV-B-CONF")
    v_unmatched = _make_sample_verdict(witness={"z": 2}, evidence_id="EV-B-UNM")
    v_unknown = _make_sample_verdict(status=VerdictStatus.UNKNOWN, witness=None, evidence_id="EV-B-UNK")
    v_nowit = _make_sample_verdict(status=VerdictStatus.DIFFERENT, witness=None, evidence_id="EV-B-NW")
    v_bad_ex = _make_sample_verdict(
        witness={"x": 5}, old_repr="5", new_repr="10", evidence_id="EV-B-EX"
    )

    assessments = evaluate_intent(
        contract,
        [
            ("a.py", "fn_ok", v_ok),
            ("a.py", "fn_reg", v_reg),
            ("a.py", "fn_conf", v_conf),
            ("a.py", "fn_other", v_unmatched),
            ("a.py", "fn_unk", v_unknown),
            ("a.py", "fn_nowit", v_nowit),
            ("a.py", "fn_bad_ex", v_bad_ex),
        ],
    )
    by_sym = {a.symbol: a for a in assessments}

    assert by_sym["fn_ok"].classification == IntentClassification.INTENDED_CHANGE
    assert by_sym["fn_reg"].classification == IntentClassification.POTENTIAL_UNINTENDED_REGRESSION
    assert by_sym["fn_conf"].classification == IntentClassification.REQUIREMENT_CONFLICT
    assert by_sym["fn_other"].classification == IntentClassification.DIFFERENT_INTENT_UNKNOWN
    assert by_sym["fn_unk"].classification == IntentClassification.INCONCLUSIVE
    # Missing witness with postcondition_expr and expected_change=None must NOT report INTENDED_CHANGE
    assert by_sym["fn_nowit"].classification != IntentClassification.INTENDED_CHANGE
    assert by_sym["fn_bad_ex"].classification == IntentClassification.POTENTIAL_UNINTENDED_REGRESSION


def test_postcondition_safe_builtins_and_error_handling(monkeypatch):
    # Safe builtins like len() must work
    ok, msg = _check_postcondition("len(result) == 3 and abs(x) == 2", {"x": -2}, "[1, 2, 3]")
    assert ok is True
    assert msg == "ok"

    # Dangerous builtins must NOT be exposed
    ok_sec, err_sec = _check_postcondition("__import__('os').getpid() > 0", {}, "1")
    assert ok_sec is False
    assert err_sec

    # Subprocess timeout handled cleanly as (False, reason) without raising
    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["python"], timeout=3.0)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    ok_to, msg_to = _check_postcondition("result > 0", {}, "1")
    assert ok_to is False
    assert "timeout" in msg_to.lower() or "timed out" in msg_to.lower() or msg_to


def test_investigate_intent_cli_and_html_pdf_sarif_outputs(tmp_path):
    repo, c1, c2 = _make_repo_with_diff(tmp_path, "intent_cli_repo")

    intent_file = tmp_path / "intent.json"
    intent_file.write_text(
        json.dumps(
            {
                "contract_id": "PR-99",
                "title": "Preserve pricing.fee",
                "requirements": [
                    {
                        "req_id": "REQ-FEE",
                        "description": "Fee threshold must not change",
                        "target_file": "pricing.py",
                        "target_symbol": "fee",
                        "expected_change": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    out_html = tmp_path / "intent_report.html"
    out_pdf = tmp_path / "intent_report.pdf"
    out_sarif = tmp_path / "intent_report.sarif"
    out_json = tmp_path / "intent_inv.json"

    rc = cli_main(
        [
            "investigate",
            str(repo),
            "--base",
            c1,
            "--head",
            c2,
            "--read-only",
            "--intent",
            str(intent_file),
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

    inv_data = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(inv_data["intent_assessments"]) == 1
    assert inv_data["intent_assessments"][0]["classification"] == "POTENTIAL_UNINTENDED_REGRESSION"
    assert inv_data["report_sha256"] == inv_data["correlated_report"]["report_sha256"]

    # Confirm intent_assessment node + assesses edge are synchronized in both top-level and correlated_report graph
    intent_nodes = [n for n in inv_data["nodes"] if n["kind"] == "intent_assessment"]
    sem_node_ids = {n["evidence_id"] for n in inv_data["nodes"] if n["kind"] == "semantic_verdict"}
    assert len(intent_nodes) == 1
    assert intent_nodes[0]["department"] == "B"
    assert intent_nodes[0]["epistemic_status"] == EpistemicStatus.INDEPENDENTLY_VERIFIED.value
    assesses_edges = [
        e for e in inv_data["edges"]
        if e["relation"] == "assesses" and e["target_id"] == intent_nodes[0]["evidence_id"]
    ]
    assert len(assesses_edges) == 1
    assert assesses_edges[0]["source_id"] in sem_node_ids
    assert len(inv_data["correlated_report"]["evidence_graph"]["nodes"]) == len(inv_data["nodes"])
    assert len(inv_data["correlated_report"]["evidence_graph"]["edges"]) == len(inv_data["edges"])

    html_text = out_html.read_text(encoding="utf-8")
    assert "Intent-Aware Classification" in html_text
    assert "Evidence Integrity Check" in html_text
    assert "POTENTIAL_UNINTENDED_REGRESSION" in html_text

    pdf_text = _extract_pdf_text_bytes(out_pdf.read_bytes())
    assert "Intent" in pdf_text
    assert "Integrity" in pdf_text

    sarif_data = json.loads(out_sarif.read_text(encoding="utf-8"))
    results = sarif_data["runs"][0]["results"]
    intent_results = [r for r in results if r["ruleId"] == "INTENT"]
    assert len(intent_results) == 1
    assert intent_results[0]["level"] == "error"

    # Also check REQUIREMENT_CONFLICT emits SARIF level="warning"
    conflict_contract = ChangeIntentContract(
        contract_id="CONF-1",
        title="Conflict",
        requirements=(
            IntentRequirement("R1", "Change", "pricing.py", "fee", expected_change=True),
            IntentRequirement("R2", "No change", "pricing.py", "fee", expected_change=False),
        ),
    )
    inv_conf = run_investigation(str(repo), base_rev=c1, head_rev=c2, read_only=True, intent_contract=conflict_contract)
    sarif_conf = render_sarif(inv_conf.correlated_report, investigation=inv_conf)
    conf_intent_res = [r for r in sarif_conf["runs"][0]["results"] if r["ruleId"] == "INTENT"]
    assert len(conf_intent_res) == 1
    assert conf_intent_res[0]["level"] == "warning"

    # Passing both intent_contract_path and intent_contract must raise ValueError
    with pytest.raises(ValueError):
        run_investigation(
            str(repo),
            base_rev=c1,
            head_rev=c2,
            intent_contract_path=str(intent_file),
            intent_contract=conflict_contract,
        )


# =============================================================================
# 3. capsule/capsule.py
# =============================================================================


def test_capsule_export_verify_roundtrip_with_sets_tuples_and_tamper_checks(tmp_path):
    repo, c1, c2 = _make_repo_with_diff(tmp_path, "cap_repo")
    inv = run_investigation(str(repo), base_rev=c1, head_rev=c2, read_only=True)

    cap_path = tmp_path / "out.tlcapsule.json"
    # Include Python set and tuple values in source_diffs to ensure deterministic JSON serialization
    cap = export_capsule(
        inv,
        str(cap_path),
        base_rev=c1,
        head_rev=c2,
        source_diffs={"changed_files": {"pricing.py", "other.py"}, "rev_pair": (c1, c2)},
    )
    assert cap["capsule_schema_version"] == CAPSULE_SCHEMA_VERSION
    assert cap["capsule_id"] == f"CAP-{cap['capsule_sha256'][:12]}"

    ver = verify_capsule(str(cap_path))
    assert ver["integrity_ok"] is True
    assert ver["schema_ok"] is True
    assert ver["recorded_sha256"] == ver["computed_sha256"]

    # Tamper capsule_id only -> integrity_ok must be False
    tampered_id_path = tmp_path / "tamper_id.tlcapsule.json"
    bad_id = dict(cap)
    bad_id["capsule_id"] = "CAP-000000000000"
    tampered_id_path.write_text(json.dumps(bad_id), encoding="utf-8")
    assert verify_capsule(str(tampered_id_path))["integrity_ok"] is False

    # Tamper payload -> integrity_ok must be False and replay_capsule must reject
    tampered_body_path = tmp_path / "tamper_body.tlcapsule.json"
    bad_body = dict(cap)
    bad_body["limitations"] = ["tampered"]
    tampered_body_path.write_text(json.dumps(bad_body), encoding="utf-8")
    assert verify_capsule(str(tampered_body_path))["integrity_ok"] is False
    with pytest.raises(ValueError, match="integrity"):
        replay_capsule(str(tampered_body_path))


def test_capsule_path_and_symlink_safety(tmp_path):
    repo, c1, c2 = _make_repo_with_diff(tmp_path, "cap_sec_repo")
    inv = run_investigation(str(repo), base_rev=c1, head_rev=c2, read_only=True)

    outside = tmp_path / "outside"
    outside.mkdir()
    target_outside = outside / "secret.json"
    target_outside.write_text("{}", encoding="utf-8")

    cap_dir = tmp_path / "capsules"
    cap_dir.mkdir()
    escaping_link = cap_dir / "escape.tlcapsule.json"
    os.symlink(target_outside, escaping_link)

    with pytest.raises(ValueError):
        export_capsule(inv, str(cap_dir / "bad\x00.tlcapsule.json"))
    with pytest.raises(ValueError):
        export_capsule(inv, str(escaping_link))
    with pytest.raises(ValueError):
        verify_capsule(str(escaping_link))
    with pytest.raises(ValueError):
        verify_capsule(str(cap_dir / "bad\x00.tlcapsule.json"))
    with pytest.raises(ValueError):
        replay_capsule(str(escaping_link))


def test_capsule_replay_expressions_functions_methods_and_async_unsupported(tmp_path):
    prov = build_provenance(str(tmp_path))
    report = _make_sample_report(tmp_path, nodes=(), edges=(), findings=())

    v_expr = _make_sample_verdict(
        expr_old="len(s) >= 2",
        expr_new="len(s) > 2",
        witness={"s": "ab"},
        old_repr="True",
        new_repr="False",
        allow_str_container=True,
    )
    v_func = SemanticVerdict(
        expr_old="def calc(x):\n    if x >= 10:\n        return 1\n    return 0\n",
        expr_new="def calc(x):\n    if x > 10:\n        return 1\n    return 0\n",
        status=VerdictStatus.DIFFERENT,
        reason="boundary",
        verified_witness={"x": 10},
        replay_outcome=ReplayOutcome(inputs={"x": 10}, old_value_repr="1", new_value_repr="0", diverged=True),
    )
    v_method = SemanticVerdict(
        expr_old="class Box:\n    def check(self, x):\n        return x >= 5\n",
        expr_new="class Box:\n    def check(self, x):\n        return x > 5\n",
        status=VerdictStatus.DIFFERENT,
        reason="method boundary",
        verified_witness={"x": 5},
        replay_outcome=ReplayOutcome(inputs={"x": 5}, old_value_repr="True", new_value_repr="False", diverged=True),
    )
    v_async = SemanticVerdict(
        expr_old="async def fetch(x):\n    return x\n",
        expr_new="async def fetch(x):\n    return x + 1\n",
        status=VerdictStatus.DIFFERENT,
        reason="async",
        verified_witness={"x": 1},
        replay_outcome=ReplayOutcome(inputs={"x": 1}, old_value_repr="1", new_value_repr="2", diverged=True),
    )

    inv = InvestigationResult(
        investigation_id="INV-CAPTEST01",
        report_sha256=report.report_sha256,
        provenance=prov,
        correlated_report=report,
        semantic_verdicts=(v_expr, v_func, v_method, v_async),
        synthesized_tests=(
            {
                "name": "test_synth_ok",
                "file": "pricing.py",
                "lineno": 1,
                "code": "def test_synth_ok():\n    assert 1 + 1 == 2\n",
            },
        ),
    )

    cap_path = tmp_path / "multi_replay.tlcapsule.json"
    export_capsule(inv, str(cap_path))

    res_ast = replay_capsule(str(cap_path), authorize_exec=False)
    assert res_ast["integrity_ok"] is True
    assert res_ast["authorization_granted"] is False
    assert res_ast["witnesses_replayed"] == 4
    checks = res_ast["witness_checks"]
    assert checks[0]["confirmed_divergent"] is True
    assert checks[1]["confirmed_divergent"] is True
    assert checks[2]["confirmed_divergent"] is True
    # AsyncFunctionDef must be reported as unsupported/unreplayable without crashing
    assert checks[3]["confirmed_divergent"] is False
    assert res_ast["synthesized_test_replays"][0]["status"] == "skipped_authorization_required"

    # Also test repo_root override + NUL rejection on repo_root
    with pytest.raises(ValueError):
        replay_capsule(str(cap_path), authorize_exec=False, repo_root="/tmp/bad\x00repo")

    override_repo = tmp_path / "override_repo"
    override_repo.mkdir()
    res_exec = replay_capsule(str(cap_path), authorize_exec=True, repo_root=str(override_repo))
    assert res_exec["authorization_granted"] is True
    assert res_exec["synthesized_test_replays"][0]["status"] == "passed"


def test_capsule_authorize_exec_pytest_timeout_handled(tmp_path, monkeypatch):
    prov = build_provenance(str(tmp_path))
    report = _make_sample_report(tmp_path, nodes=(), edges=(), findings=())
    inv = InvestigationResult(
        investigation_id="INV-CAPTIMEOUT",
        report_sha256=report.report_sha256,
        provenance=prov,
        correlated_report=report,
        synthesized_tests=(
            {
                "name": "test_slow",
                "file": "a.py",
                "lineno": 1,
                "code": "def test_slow():\n    assert True\n",
            },
        ),
    )
    cap_path = tmp_path / "timeout.tlcapsule.json"
    export_capsule(inv, str(cap_path))

    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["pytest"], timeout=10.0)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    res = replay_capsule(str(cap_path), authorize_exec=True, repo_root=str(tmp_path))
    assert res["synthesized_test_replays"][0]["status"] == "timeout"


def test_capsule_cli_subcommands_and_readonly_containment(tmp_path, capsys):
    repo, c1, c2 = _make_repo_with_diff(tmp_path, "cli_cap_repo")

    # 1. read_only=True must reject --export-capsule inside repo_root
    inside_cap = repo / "inside.tlcapsule.json"
    rc_bad = cli_main(
        [
            "investigate",
            str(repo),
            "--base",
            c1,
            "--head",
            c2,
            "--read-only",
            "--export-capsule",
            str(inside_cap),
        ]
    )
    assert rc_bad == 2
    assert not inside_cap.exists()
    capsys.readouterr()

    # Direct API call also raises ValueError
    with pytest.raises(ValueError):
        run_investigation(
            str(repo),
            base_rev=c1,
            head_rev=c2,
            read_only=True,
            export_capsule_path=str(inside_cap),
        )

    # 2. read_only=True allows --export-capsule outside repo_root
    outside_cap = tmp_path / "external.tlcapsule.json"
    rc_ok = cli_main(
        [
            "investigate",
            str(repo),
            "--base",
            c1,
            "--head",
            c2,
            "--read-only",
            "--export-capsule",
            str(outside_cap),
        ]
    )
    assert rc_ok == 0
    assert outside_cap.is_file()
    capsys.readouterr()

    # 3. export-capsule CLI subcommand from serialized InvestigationResult JSON
    inv_json = tmp_path / "inv.json"
    assert cli_main(["investigate", str(repo), "--base", c1, "--head", c2, "--read-only", "--out-json", str(inv_json)]) == 0
    capsys.readouterr()

    exported_cap = tmp_path / "from_cli.tlcapsule.json"
    assert (
        cli_main(
            [
                "export-capsule",
                str(inv_json),
                "--out",
                str(exported_cap),
                "--base",
                c1,
                "--head",
                c2,
                "--json",
            ]
        )
        == 0
    )
    exp_out = json.loads(capsys.readouterr().out)
    assert exp_out["capsule_id"].startswith("CAP-")
    assert verify_capsule(str(exported_cap))["integrity_ok"] is True

    # 4. replay-capsule CLI subcommand (AST-only & with --repo + --authorize-exec)
    assert cli_main(["replay-capsule", str(exported_cap), "--repo", str(repo), "--json"]) == 0
    rep_out = json.loads(capsys.readouterr().out)
    assert rep_out["integrity_ok"] is True
    assert rep_out["authorization_granted"] is False
    assert rep_out["witnesses_replayed"] >= 1
    assert rep_out["all_witnesses_confirmed"] is True

    assert cli_main(["replay-capsule", str(exported_cap), "--authorize-exec", "--repo", str(repo), "--json"]) == 0
    rep_exec_out = json.loads(capsys.readouterr().out)
    assert rep_exec_out["integrity_ok"] is True
    assert rep_exec_out["authorization_granted"] is True
    assert rep_exec_out["all_witnesses_confirmed"] is True


# =============================================================================
# 4. investigation_result_from_dict() round-trip fidelity
# =============================================================================


def test_investigation_result_from_dict_roundtrip_fidelity(tmp_path):
    investigation_result_from_dict = _get_investigation_result_from_dict()
    repo, c1, c2 = _make_repo_with_diff(tmp_path, "roundtrip_repo")

    intent_file = tmp_path / "intent.json"
    intent_file.write_text(
        json.dumps(
            {
                "contract_id": "RT-1",
                "title": "Roundtrip intent",
                "requirements": [
                    {
                        "req_id": "R-1",
                        "description": "Expect no change",
                        "target_file": "pricing.py",
                        "target_symbol": "fee",
                        "expected_change": False,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    inv = run_investigation(
        str(repo),
        base_rev=c1,
        head_rev=c2,
        read_only=True,
        intent_contract_path=str(intent_file),
    )
    original_dict = inv.to_dict()
    rehydrated = investigation_result_from_dict(json.loads(json.dumps(original_dict)))

    assert isinstance(rehydrated, InvestigationResult)
    assert rehydrated.schema_version == INVESTIGATION_SCHEMA_VERSION
    assert rehydrated.investigation_id == inv.investigation_id
    assert rehydrated.report_sha256 == inv.report_sha256
    assert rehydrated.correlated_report.report_sha256 == inv.correlated_report.report_sha256
    assert len(rehydrated.nodes) == len(inv.nodes)
    assert len(rehydrated.edges) == len(inv.edges)
    assert len(rehydrated.semantic_verdicts) == len(inv.semantic_verdicts)
    assert rehydrated.intent_assessments == inv.intent_assessments
    assert rehydrated.to_dict() == original_dict
