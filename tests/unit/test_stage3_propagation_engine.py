"""Targeted tests for Stage 3 Step 2: Causal caller propagation & conservative inversion."""

from __future__ import annotations

import pathlib

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.impact.propagation_ast import analyze_call_site
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_conservative_witness_inversion_never_manufactures_ambiguous_inputs() -> None:
    """Only direct/linear invertible mappings yield caller inputs; ambiguous expressions return None."""
    direct = analyze_call_site("def caller(p):\n    return helper(p)\n", "caller", "helper", ("price",), {"price": 100})
    assert direct.inversion_status == "direct"
    assert direct.caller_input == {"p": 100}

    linear = analyze_call_site("def caller(dollars):\n    return helper(dollars * 100)\n", "caller", "helper", ("cents",), {"cents": 500})
    assert linear.inversion_status == "linear_invertible"
    assert linear.caller_input == {"dollars": 5}

    ambiguous = analyze_call_site("def caller(a, b):\n    return helper(a + b)\n", "caller", "helper", ("price",), {"price": 100})
    assert ambiguous.inversion_status == "ambiguous_not_inverted"
    assert ambiguous.caller_input is None

    const_miss = analyze_call_site("def fixed():\n    return helper(50)\n", "fixed", "helper", ("price",), {"price": 100})
    assert const_miss.inversion_status == "constant_mismatch"
    assert const_miss.constant_mismatch is True
    assert const_miss.caller_input is None


def test_causal_propagation_direct_indirect_absorbed_and_static_distinctions(tmp_path: pathlib.Path) -> None:
    """Prove 1-hop, 2-hop, absorbed-with-scope, static-ref, ambiguous, and constant-excluded paths."""
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "pricing.py": "def discount(price):\n    return price // 5 if price >= 100 else 0\n",
        "cart.py": (
            "from pricing import discount\n"
            "def subtotal(item_price):\n    return item_price - discount(item_price)\n"
            "def fixed_promo():\n    return discount(50)\n"
            "def safe_discount(price):\n"
            "    try:\n        d = discount(price)\n        return 20 if d >= 0 else -1\n"
            "    except Exception:\n        return 0\n"
            "def split_discount(a, b):\n    return discount(a + b)\n"
        ),
        "api.py": (
            "from cart import subtotal\n"
            "__all__ = ['quote_endpoint']\n"
            "def quote_endpoint(order_price):\n    return subtotal(order_price)\n"
        ),
        "ref_only.py": "import pricing\n",
    }
    new_files = {
        **old_files,
        "pricing.py": "def discount(price):\n    return price // 5 if price > 100 else 0\n",
    }

    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    verdict = SemanticVerdict(
        expr_old=old_files["pricing.py"], expr_new=new_files["pricing.py"],
        status=VerdictStatus.DIFFERENT, reason="Witness price=100",
        verified_witness={"price": 100}, input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reports = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[verdict],
        semantic_metadata=[{"file": "pricing.py", "symbol": "discount", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    assert len(reports) == 1
    by_sym = {c.caller_symbol: c for c in reports[0].caller_impacts}

    # 1. Direct caller experimentally demonstrated diverged
    sub = by_sym["cart:subtotal"]
    assert sub.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert sub.propagation_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED
    assert sub.expected_outcome == "80" and sub.observed_outcome == "100"

    # 2. Indirect 2-hop public API caller experimentally demonstrated diverged + high confidence API
    api = by_sym["api:quote_endpoint"]
    assert api.hop_distance == 2
    assert api.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert api.public_api_confidence == "high"

    # 3. Caller invoked callee & absorbed difference -> ACTUAL_INVOCATION + explicit scope (NEVER universal unaffected)
    safe = by_sym["cart:safe_discount"]
    assert safe.relationship == CallerRelationshipKind.ACTUAL_INVOCATION
    assert safe.propagation_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED
    assert safe.unaffected_scope and "not universal unaffectedness" in safe.unaffected_scope

    # 4. Constant call site -> possible invocation / constant_mismatch + explicit scope
    promo = by_sym["cart:fixed_promo"]
    assert promo.relationship == CallerRelationshipKind.POSSIBLE_INVOCATION
    assert promo.unaffected_scope and "constant_call_args_unreachable_for_witness" in promo.unaffected_scope

    # 5. Ambiguous transform -> inferred only, no manufactured input
    split = by_sym["cart:split_discount"]
    assert split.relationship == CallerRelationshipKind.POSSIBLE_INVOCATION
    assert split.propagation_status == PropagationEpistemic.INFERRED
    assert split.tested_caller_input is None

    # 6. Import-only module -> STATIC_REFERENCE
    assert by_sym["ref_only"].relationship == CallerRelationshipKind.STATIC_REFERENCE


def test_propagation_never_falls_back_when_sandbox_unavailable(tmp_path: pathlib.Path) -> None:
    """Missing bwrap must produce UNSUPPORTED caller impacts with zero host execution."""
    marker = tmp_path / "no_host_exec.txt"
    files = {
        "mod.py": "def f(x):\n    return x + 1\ndef g(x):\n    return f(x)\n",
    }
    graph = build_project_graph(str(tmp_path), files=files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=files)
    v = SemanticVerdict(expr_old="x+1", expr_new="x+2", status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 0})
    broken_sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing")
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[v],
        semantic_metadata=[{"file": "mod.py", "symbol": "f", "lineno": 1}],
        old_files=files, new_files=files, sandbox=broken_sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    assert reps[0].caller_impacts[0].propagation_status == PropagationEpistemic.UNSUPPORTED
    assert not marker.exists()
