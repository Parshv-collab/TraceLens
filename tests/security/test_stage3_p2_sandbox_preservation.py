"""Stage 3.1 P2 security tests: static purity never weakens OsSandbox or execution policy."""

from __future__ import annotations

import pathlib

from tracelens.contracts import (
    CallerRelationshipKind,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.diff_runner import compare_callables_sandboxed
from tracelens.semantic.effect_scope import analyze_callable_effects
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def test_clean_effect_profile_never_bypasses_sandbox_or_policy(tmp_path: pathlib.Path) -> None:
    """Zero static sinks must NEVER permit host execution when OsSandbox is unavailable or policy denies exec."""
    src_old = "def f(x):\n    return x + 1\ndef caller(x):\n    return f(x)\n"
    src_new = "def f(x):\n    return x + 2\ndef caller(x):\n    return f(x)\n"
    prof = analyze_callable_effects(src_new, "caller")
    assert not prof.has_blocking_sinks
    assert not prof.has_state_mutation
    assert not prof.has_unresolved_dynamic

    broken_sb = OsSandbox(bwrap_path="/nonexistent/bwrap_missing")

    # Tier 2 still refuses execution with UNSUPPORTED when sandbox missing
    t2 = compare_callables_sandboxed(src_old, src_new, func_name="caller", sandbox=broken_sb)
    assert t2.status == VerdictStatus.UNSUPPORTED
    assert t2.input_origin == InputOrigin.UNEXECUTABLE

    # Stage 3 still refuses execution under allow_execution=False even with valid sandbox
    files = {"mod.py": src_new}
    old_files = {"mod.py": src_old}
    graph = build_project_graph(str(tmp_path), files=files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=files)
    sv = SemanticVerdict(expr_old=src_old, expr_new=src_new, status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"x": 1})
    meta = [{"file": "mod.py", "symbol": "f", "lineno": 1}]

    reps_denied = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv], semantic_metadata=meta,
        old_files=old_files, new_files=files, sandbox=OsSandbox(work_parent=str(tmp_path)),
        policy=ExecutionPolicy(allow_execution=False, allow_sandboxed_propagation=True),
    )
    assert reps_denied[0].caller_impacts[0].propagation_status == PropagationEpistemic.UNSUPPORTED
    assert reps_denied[0].caller_impacts[0].input_origin == InputOrigin.UNEXECUTABLE

    reps_no_sb = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv], semantic_metadata=meta,
        old_files=old_files, new_files=files, sandbox=broken_sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    assert reps_no_sb[0].caller_impacts[0].propagation_status == PropagationEpistemic.UNSUPPORTED
    assert reps_no_sb[0].caller_impacts[0].input_origin == InputOrigin.UNEXECUTABLE


def test_mixed_repo_separates_transitive_sink_reflection_sibling_pure_and_global_state(tmp_path: pathlib.Path) -> None:
    """One investigation classifies pure sibling, transitive helper sink, getattr sink, and global mutation accurately."""
    sb = OsSandbox(work_parent=str(tmp_path))
    broken_or_real = sb
    if not broken_or_real.is_available():
        return

    old_files = {
        "pricing.py": "def calc(p):\n    return p // 10 if p >= 50 else 0\n",
        "sinks.py": "from pathlib import Path\ndef save_audit(val):\n    Path('/tmp/should_not_run.log').write_text(str(val))\n",
        "app.py": (
            "import os\n"
            "from pricing import calc\n"
            "from sinks import save_audit\n"
            "_HITS = 0\n"
            "def via_transitive(p):\n    save_audit(p)\n    return calc(p)\n"
            "def uses_getattr(p):\n    return getattr(os, 'getpid')() + calc(p)\n"
            "def bumps_global_same_ret(p):\n    global _HITS\n    _HITS += calc(p)\n    return 0\n"
            "def pure_quote(p):\n    return p - calc(p)\n"
        ),
    }
    new_files = {**old_files, "pricing.py": "def calc(p):\n    return p // 10 if p > 50 else 0\n"}
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    sv = SemanticVerdict(
        expr_old=old_files["pricing.py"], expr_new=new_files["pricing.py"],
        status=VerdictStatus.DIFFERENT, reason="w", verified_witness={"p": 50},
        input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext, semantic_verdicts=[sv],
        semantic_metadata=[{"file": "pricing.py", "symbol": "calc", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_sym["app:via_transitive"].propagation_status == PropagationEpistemic.UNSUPPORTED
    assert "save_audit" in by_sym["app:via_transitive"].uncertainty
    assert by_sym["app:uses_getattr"].propagation_status == PropagationEpistemic.UNSUPPORTED
    assert "getattr" in by_sym["app:uses_getattr"].uncertainty.lower()
    assert by_sym["app:bumps_global_same_ret"].propagation_status == PropagationEpistemic.UNKNOWN
    assert by_sym["app:pure_quote"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_sym["app:pure_quote"].expected_outcome == "45"
    assert by_sym["app:pure_quote"].observed_outcome == "50"
