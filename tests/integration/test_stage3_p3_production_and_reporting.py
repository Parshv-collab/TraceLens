"""Phase 3 & 4 regression tests: production runtime seeds, renames, effect pairs, merge symmetry, reporting."""

from __future__ import annotations

import json
import pathlib
import subprocess

import pytest

from tracelens.contracts import (
    CallerImpactRecord,
    CallerRelationshipKind,
    InputOrigin,
    ParamProvenance,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
    investigation_result_from_dict,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.impact.propagation_compare import merge_dual_sandbox_records
from tracelens.investigate import run_investigation
from tracelens.reporting.html_report import render_html_report
from tracelens.reporting.pdf_report import render_pdf_report
from tracelens.reporting.sarif import render_sarif
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.effect_scope import (
    RepoEffectIndex,
    analyze_caller_effects_pair,
    merge_effect_profiles,
)
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _git(repo: pathlib.Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=True).stdout.strip()


def test_old_snapshot_reexport_side_effects_and_merge_symmetry(tmp_path: pathlib.Path) -> None:
    """Old-only re-export sinks must not be masked by new_tree graph; merges must be order-independent."""
    eff_old = {
        "core.py": "def callee(x):\n    return x\n",
        "writer.py": "from pathlib import Path\ndef write_log():\n    Path('/tmp/x').write_text('a')\n",
        "mod_old.py": "from core import callee\nfrom writer import write_log\ndef helper(x):\n    write_log()\n    return callee(x)\n",
        "mod_new.py": "from core import callee\ndef helper(x):\n    return callee(x)\n",
        "dispatch.py": "from mod_old import helper\n",
        "entry.py": "from dispatch import helper\ndef run(x):\n    return helper(x)\n",
    }
    eff_new = {**eff_old, "dispatch.py": "from mod_new import helper\n", "core.py": "def callee(x):\n    return x + 1\n"}
    g_new = build_project_graph(str(tmp_path), files=eff_new)
    ext_new = build_extended_graph_intel(str(tmp_path), g_new, files=eff_new)
    ep_ab = analyze_caller_effects_pair("entry:run", eff_old, eff_new, g_new, ext_new, RepoEffectIndex(eff_old), RepoEffectIndex(eff_new))
    ep_ba = merge_effect_profiles(
        analyze_caller_effects_pair("entry:run", eff_old, eff_new, g_new, ext_new, RepoEffectIndex(eff_old), RepoEffectIndex(eff_new)),
    )
    assert ep_ab.has_blocking_sinks is True
    assert [(f.kind, f.label) for f in ep_ab.findings] == [(f.kind, f.label) for f in ep_ba.findings]

    # Symmetric merge across old/new probe order
    r_not_inv = CallerImpactRecord(
        caller_symbol="m:f", caller_file="m.py", caller_lineno=1, hop_distance=1, call_path=("c:g", "m:f"),
        relationship=CallerRelationshipKind.POSSIBLE_INVOCATION, propagation_status=PropagationEpistemic.INFERRED,
        unaffected_scope="callee_not_invoked", arg_mapping_summary="x <- x", inversion_status="cfg_z3_unique",
        tested_caller_input={"x": 1}, input_origin=InputOrigin.STATISTICALLY_INFERRED,
        expected_outcome="0", observed_outcome="0", param_provenance=(ParamProvenance("x", "uniquely_determined", "1", True),),
    )
    r_actual = CallerImpactRecord(
        caller_symbol="m:f", caller_file="m.py", caller_lineno=1, hop_distance=1, call_path=("c:g", "m:f"),
        relationship=CallerRelationshipKind.ACTUAL_INVOCATION, propagation_status=PropagationEpistemic.EXPERIMENTALLY_OBSERVED,
        unaffected_scope="observed_on_one", arg_mapping_summary="x <- x", inversion_status="cfg_z3_unique",
        tested_caller_input={"x": 2}, input_origin=InputOrigin.STATISTICALLY_INFERRED,
        expected_outcome="0", observed_outcome="0", param_provenance=(ParamProvenance("x", "uniquely_determined", "2", True),),
    )
    m1 = merge_dual_sandbox_records([r_not_inv, r_actual])
    m2 = merge_dual_sandbox_records([r_actual, r_not_inv])
    assert m1.relationship == m2.relationship == CallerRelationshipKind.ACTUAL_INVOCATION
    assert m1.propagation_status == m2.propagation_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED
    assert m1.tested_caller_input == m2.tested_caller_input == {"x": 2}


def test_run_investigation_wires_runtime_seeds_renames_and_full_reporting_pipeline(tmp_path: pathlib.Path) -> None:
    """End-to-end run_investigation propagates runtime seeds cleanly, tracks renames, and preserves all P3 evidence."""
    if not OsSandbox().is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    rp = tmp_path / "repo"
    rp.mkdir()
    _git(rp, "init")
    _git(rp, "config", "user.email", "t@t.local")
    _git(rp, "config", "user.name", "T")

    (rp / "core.py").write_text("def discount(p: int) -> int:\n    return p // 5 if p >= 100 else 0\n")
    (rp / "service.py").write_text(
        "from core import discount\n"
        "def ship_unconstrained(weight: int, price: int) -> int:\n"
        "    return weight + price - discount(price)\n"
        "def guarded_order(tier: int, price: int) -> int:\n"
        "    if tier >= 2:\n        return price - discount(price)\n    return price\n"
    )
    (rp / "unrelated.py").write_text(
        "from core import discount\n"
        "def ship_unconstrained(weight: int, price: int) -> int:\n"
        "    return weight + price - discount(price)\n"
    )
    (rp / "moved_old.py").write_text("from core import discount\ndef moved_fn(x: int) -> int:\n    return x - discount(x)\n")
    (rp / "main.py").write_text("from service import ship_unconstrained, guarded_order\nship_unconstrained(7, 50)\nguarded_order(5, 50)\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v1")

    (rp / "core.py").write_text("def discount(p: int) -> int:\n    return p // 5 if p > 100 else 0\n")
    (rp / "moved_old.py").unlink()
    (rp / "moved_new.py").write_text("from core import discount\ndef moved_fn(x: int) -> int:\n    return x - discount(x)\n")
    (rp / "new_only.py").write_text("from core import discount\ndef brand_new(x: int) -> int:\n    return x - discount(x)\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v2")

    res = run_investigation(
        str(rp), base_rev="HEAD~1", head_rev="HEAD", src=".", tests_dir="tests",
        entry="main.py", run_runtime=True,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    callers = {c["caller_symbol"]: c for g in res.root_cause_groups for c in g["affected_callers"]}

    # 1. Runtime seeds from main.py solve service:ship_unconstrained & seed service:guarded_order, without leaking to unrelated.py
    ship = callers["service:ship_unconstrained"]
    assert ship["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert ship["tested_caller_input"] == {"price": 100, "weight": 7}
    assert {p["param"]: p["source"] for p in ship["param_provenance"]}["weight"] == "runtime_seeded"

    g_ord = callers["service:guarded_order"]
    assert g_ord["tested_caller_input"] == {"price": 100, "tier": 5}
    assert {p["param"]: p["source"] for p in g_ord["param_provenance"]}["tier"] == "runtime_seeded"

    unrel = callers["unrelated:ship_unconstrained"]
    assert unrel["tested_caller_input"] is None

    # 2. Renamed caller file executes across old & new names inside sandbox and detects divergence
    moved = callers["moved_new:moved_fn"]
    assert moved["relationship"] == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE.value
    assert moved["tested_caller_input"] == {"x": 100}

    # 3. Brand-new caller absent from old snapshot is not confused with Conservative decline on direct
    new_only = callers["new_only:brand_new"]
    assert "only_in_new" in new_only["inversion_status"] or "missing_in_old" in json.dumps(new_only.get("inversion_diagnostics", {}))
    assert "[shared_" not in ship["arg_mapping_summary"]

    # 4. Roundtrip & reporting outputs preserve param_provenance, inversion_status, and diagnostics
    rt = investigation_result_from_dict(res.to_dict())
    assert rt.root_cause_groups == res.root_cause_groups
    assert res.reproducers[0]["propagated_callers"]
    rep_ship = next(p for p in res.reproducers[0]["propagated_callers"] if p["caller_symbol"] == "service:ship_unconstrained")
    assert rep_ship["inversion_status"] and rep_ship["param_provenance"]

    pdf_path = tmp_path / "report.pdf"
    html_txt = render_html_report(res.correlated_report, investigation=res)
    render_pdf_report(res.correlated_report, str(pdf_path), investigation=res)
    sarif_obj = render_sarif(res.correlated_report, investigation=res)

    assert "runtime_seeded" in html_txt and "Technical Inversion Appendix" in html_txt
    assert pdf_path.exists() and pdf_path.stat().st_size > 1000
    prop_results = [r for r in sarif_obj["runs"][0]["results"] if r["properties"]["findingId"].startswith("PROP-")]
    assert prop_results and all("inversionStatus" in r["properties"] and "paramProvenance" in r["properties"] for r in prop_results)


def test_old_new_target_specs_and_renamed_callee_file(tmp_path: pathlib.Path) -> None:
    """Renamed callee files and differing old/new SemanticVerdict target metadata remain separate."""
    if not OsSandbox(work_parent=str(tmp_path)).is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    rp = tmp_path / "callee_rename"
    rp.mkdir()
    _git(rp, "init")
    _git(rp, "config", "user.email", "t@t.local")
    _git(rp, "config", "user.name", "T")
    (rp / "pricing_v1.py").write_text("def discount(p: int, div: int = 5) -> int:\n    return p // div if p >= 100 else 0\n")
    (rp / "cart.py").write_text("from pricing_v1 import discount\ndef quote(p: int) -> int:\n    return p - discount(p)\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v1")
    old_v1 = (rp / "pricing_v1.py").read_text()
    (rp / "pricing_v1.py").unlink()
    (rp / "pricing_v2.py").write_text("def discount(p: int, div: int = 4) -> int:\n    return p // div if p > 100 else 0\n")
    (rp / "cart.py").write_text("from pricing_v2 import discount\ndef quote(p: int) -> int:\n    return p - discount(p)\n")
    _git(rp, "add", ".")
    _git(rp, "commit", "-m", "v2")

    old_files = {"pricing_v1.py": old_v1, "cart.py": "from pricing_v1 import discount\ndef quote(p: int) -> int:\n    return p - discount(p)\n"}
    new_files = {"pricing_v2.py": (rp / "pricing_v2.py").read_text(), "cart.py": (rp / "cart.py").read_text()}
    g = build_project_graph(str(rp), files=new_files)
    ext = build_extended_graph_intel(str(rp), g, files=new_files)
    sv = SemanticVerdict(
        expr_old="p // 5 if p >= 100 else 0", expr_new="p // 5 if p > 100 else 0",
        status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"p": 100},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(rp), graph=g, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "pricing_v2.py", "symbol": "discount", "lineno": 1}],
        old_files=old_files, new_files=new_files, reverse_renames={"pricing_v2.py": "pricing_v1.py"},
        sandbox=OsSandbox(work_parent=str(tmp_path)),
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    q = reps[0].caller_impacts[0]
    assert q.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert "callee_signature_changed" in json.dumps(q.inversion_diagnostics)
