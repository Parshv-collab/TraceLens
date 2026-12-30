"""Integration tests for Stage 3 root-cause grouping, EvidenceGraph passes, and full pipeline."""

from __future__ import annotations

import pathlib
import subprocess

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    IntentAssessment,
    IntentClassification,
    PropagationEpistemic,
    investigation_result_from_dict,
)
from tracelens.correlation.integrity import verify_evidence_integrity
from tracelens.correlation.root_cause import build_root_cause_groups
from tracelens.investigate import run_investigation
from tracelens.sandbox import OsSandbox


def _git(repo: pathlib.Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True)
    return res.stdout.strip()


def test_root_cause_grouping_preserves_separate_converging_edits_and_intent_separation() -> None:
    """Separate root bugs converging on one caller must remain distinct; intent stays non-conflated."""
    prop_a = {
        "root_symbol": "tax:calc_tax", "root_file": "tax.py", "root_lineno": 1,
        "root_verdict_status": "DIFFERENT", "verified_witness": {"amount": 100},
        "caller_impacts": [
            {
                "caller_symbol": "checkout:finalize_order", "caller_file": "checkout.py", "caller_lineno": 5,
                "hop_distance": 1, "call_path": ["tax:calc_tax", "checkout:finalize_order"],
                "relationship": CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value,
                "propagation_status": PropagationEpistemic.EXPERIMENTALLY_OBSERVED.value,
                "tested_caller_input": {"amount": 100}, "expected_outcome": "110", "observed_outcome": "120",
                "public_api_confidence": "high", "public_api_evidence": ["decorator:app.route"],
            },
        ],
    }
    prop_b = {
        "root_symbol": "shipping:calc_ship", "root_file": "shipping.py", "root_lineno": 1,
        "root_verdict_status": "DIFFERENT", "verified_witness": {"weight": 5},
        "caller_impacts": [
            {
                "caller_symbol": "checkout:finalize_order", "caller_file": "checkout.py", "caller_lineno": 5,
                "hop_distance": 1, "call_path": ["shipping:calc_ship", "checkout:finalize_order"],
                "relationship": CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value,
                "propagation_status": PropagationEpistemic.EXPERIMENTALLY_OBSERVED.value,
                "tested_caller_input": {"weight": 5}, "expected_outcome": "15", "observed_outcome": "25",
                "public_api_confidence": "none",
            },
        ],
    }
    intents = [
        IntentAssessment(
            symbol="shipping:calc_ship", file="shipping.py", semantic_status="DIFFERENT",
            classification=IntentClassification.INTENDED_CHANGE, explanation="Approved shipping rate change.",
        ),
    ]
    groups = build_root_cause_groups(propagation_reports=[prop_a, prop_b], intent_assessments=intents)
    assert len(groups) == 2
    by_root = {g.root_symbol: g for g in groups}
    assert by_root["tax:calc_tax"].group_id != by_root["shipping:calc_ship"].group_id
    assert by_root["tax:calc_tax"].affected_callers[0]["caller_symbol"] == "checkout:finalize_order"
    assert by_root["shipping:calc_ship"].affected_callers[0]["caller_symbol"] == "checkout:finalize_order"
    # Propagated intended change must NOT automatically become confirmed_regression
    assert by_root["shipping:calc_ship"].regression_classification == "intended_change"


def test_full_investigation_pipeline_produces_stage3_propagation_root_causes_and_valid_graph(
    tmp_path: pathlib.Path,
) -> None:
    """End-to-end run_investigation wires ExtendedGraphIntel, OsSandbox propagation, RootCauseGroups, and EvidenceGraph."""
    if not OsSandbox().is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    _git(tmp_path, "init")
    _git(tmp_path, "config", "user.email", "test@tracelens.dev")
    _git(tmp_path, "config", "user.name", "TraceLens Test")

    (tmp_path / "pricing.py").write_text("def discount(price):\n    return price // 5 if price >= 100 else 0\n")
    (tmp_path / "cart.py").write_text(
        "from pricing import discount\n"
        "def subtotal(item_price):\n    return item_price - discount(item_price)\n"
        "def absorbed_quote(price):\n    d = discount(price)\n    return 50 if d >= 0 else 0\n"
    )
    (tmp_path / "api.py").write_text(
        "from cart import subtotal\n__all__ = ['quote_endpoint']\n"
        "def quote_endpoint(order_price):\n    return subtotal(order_price)\n"
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text(
        "from api import quote_endpoint\n"
        "def test_small_order():\n    assert quote_endpoint(50) == 50\n"
    )
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "v1 baseline")

    (tmp_path / "pricing.py").write_text("def discount(price):\n    return price // 5 if price > 100 else 0\n")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-m", "v2 boundary tweak")

    res = run_investigation(
        str(tmp_path), base_rev="HEAD~1", head_rev="HEAD", src=".", tests_dir="tests",
        allow_sandboxed_propagation=True,
    )

    assert len(res.propagation_reports) >= 1
    assert len(res.root_cause_groups) == 1
    rcg = res.root_cause_groups[0]
    assert rcg["root_symbol"] == "pricing:discount"
    assert rcg["evidence_ids"]
    callers = {c["caller_symbol"]: c for c in rcg["affected_callers"]}
    assert callers["cart:subtotal"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert callers["api:quote_endpoint"]["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert callers["cart:absorbed_quote"]["relationship"] == CallerRelationshipKind.ACTUAL_INVOCATION.value
    assert callers["cart:absorbed_quote"]["unaffected_scope"]
    assert len(rcg["public_apis_impacted"]) >= 1

    # EvidenceGraph integrity + Stage 3 nodes & provenance edges
    assert verify_evidence_integrity(res.correlated_report).valid is True
    node_kinds = {n.kind for n in res.nodes}
    assert "caller_propagation" in node_kinds
    assert "root_cause_group" in node_kinds
    edge_rels = {e.relation for e in res.edges}
    assert {"propagates_to", "absorbed_by", "root_cause_of", "groups_symptom"}.issubset(edge_rels)

    # Serialization roundtrip retains Stage 3 structures
    rt = investigation_result_from_dict(res.to_dict())
    assert rt.root_cause_groups == res.root_cause_groups
    assert rt.propagation_reports == res.propagation_reports
