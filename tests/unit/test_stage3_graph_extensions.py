"""Focused unit tests for Stage 3 Step 1: Graph extensions and contracts."""

from __future__ import annotations

import json
import pathlib

from tracelens.contracts import (
    CallerImpactRecord,
    CallerRelationshipKind,
    CorrelatedReport,
    InputOrigin,
    InvestigationResult,
    PropagationEpistemic,
    PropagationReport,
    RootCauseGroup,
    investigation_result_from_dict,
)
from tracelens.security import build_provenance
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_extended_graph_intel_decorators_callbacks_cycles_apis_and_dynamic(tmp_path: pathlib.Path) -> None:
    """Verify decorators, callbacks, recursive cycles, evidence-backed APIs, and dynamic boundaries."""
    files = {
        "pkg/__init__.py": "from .api import public_endpoint\n",
        "pkg/helpers.py": (
            "def trace_dec(fn):\n"
            "    return fn\n\n"
            "def callback_worker(x):\n"
            "    return x * 2\n\n"
            "def _internal_only(x):\n"
            "    return x - 1\n\n"
            "def helper_unexported(x):\n"
            "    return x + 1\n"
        ),
        "pkg/cycles.py": (
            "def ping(n):\n"
            "    return pong(n - 1) if n > 0 else 0\n\n"
            "def pong(n):\n"
            "    return ping(n - 1) if n > 0 else 1\n"
        ),
        "pkg/api.py": (
            "from .helpers import trace_dec, callback_worker, _internal_only\n\n"
            "__all__ = ['public_endpoint']\n\n"
            "def app_route_stub(x):\n    pass\n\n"
            "def dispatch_dynamic(obj, name, val):\n"
            "    fn = getattr(obj, name)\n"
            "    return fn(val)\n\n"
            "@trace_dec\n"
            "def public_endpoint(x):\n"
            "    handlers = {'run': callback_worker}\n"
            "    return handlers['run'](x)\n"
        ),
    }
    graph = build_project_graph(str(tmp_path), files=files)
    intel = build_extended_graph_intel(str(tmp_path), graph, files=files)

    # 1. Decorator edges
    assert ("pkg.api:public_endpoint", "pkg.helpers:trace_dec") in intel.decorator_edges
    # 2. Callback / dispatch-table edges
    assert ("pkg.api:public_endpoint", "pkg.helpers:callback_worker", "dispatch_table") in intel.callback_edges
    # 3. Cycles detected (mutual recursion ping <-> pong)
    assert ("pkg.cycles:ping", "pkg.cycles:pong") in intel.call_cycles
    # 4. Evidence-backed public API confidence (not all non-underscore marked high!)
    pub_sig = intel.public_api_signals["pkg.api:public_endpoint"]
    assert pub_sig.confidence == "high"
    assert any("__all__" in ev for ev in pub_sig.evidence)
    helper_sig = intel.public_api_signals["pkg.helpers:helper_unexported"]
    assert helper_sig.confidence == "low"
    assert "_internal_only" not in {s.split(":")[1] for s in intel.public_api_signals if ":" in s}
    # 5. Dynamic boundaries recorded explicitly
    assert any(b["reason"] == "dynamic_getattr" and b["symbol"] == "pkg.api:dispatch_dynamic" for b in intel.dynamic_boundaries)
    assert any(b["reason"] == "subscript_dispatch" and b["symbol"] == "pkg.api:public_endpoint" for b in intel.dynamic_boundaries)


def test_stage3_contracts_roundtrip(tmp_path: pathlib.Path) -> None:
    """Verify PropagationReport & RootCauseGroup serialize and roundtrip cleanly."""
    prov = build_provenance(str(tmp_path))
    rec = CallerImpactRecord(
        caller_symbol="pkg.api:quote",
        caller_file="pkg/api.py",
        caller_lineno=12,
        hop_distance=2,
        call_path=("pkg.pricing:discount", "pkg.cart:total", "pkg.api:quote"),
        relationship=CallerRelationshipKind.DEMONSTRATED_DIVERGENCE,
        propagation_status=PropagationEpistemic.EXPERIMENTALLY_OBSERVED,
        unaffected_scope=None,
        arg_mapping_summary="direct pass-through x",
        inversion_status="direct",
        tested_caller_input={"price": 100},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
        expected_outcome="80",
        observed_outcome="100",
        public_api_evidence=("Listed in module __all__",),
        public_api_confidence="high",
    )
    rep = PropagationReport(
        root_symbol="pkg.pricing:discount",
        root_file="pkg/pricing.py",
        root_lineno=4,
        root_verdict_status="DIFFERENT",
        verified_witness={"price": 100},
        caller_impacts=(rec,),
    )
    grp = RootCauseGroup(
        group_id="RC-0001",
        root_symbol="pkg.pricing:discount",
        root_file="pkg/pricing.py",
        root_lineno=4,
        what_changed="Boundary >= 100 changed to > 100",
        severity="high",
        severity_reason="Propagated divergence reaches high-confidence public API pkg.api:quote",
        regression_classification="unexplained_behavioural_change",
        affected_callers=(rec.to_dict(),),
        affected_modules=("pkg.pricing", "pkg.api"),
    )
    inv = InvestigationResult(
        investigation_id="INV-S3",
        report_sha256="abc",
        provenance=prov,
        correlated_report=CorrelatedReport(report_sha256="abc", provenance=prov),
        propagation_reports=(rep.to_dict(),),
        root_cause_groups=(grp.to_dict(),),
    )
    raw = json.loads(json.dumps(inv.to_dict()))
    restored = investigation_result_from_dict(raw)
    assert restored.to_dict() == raw
