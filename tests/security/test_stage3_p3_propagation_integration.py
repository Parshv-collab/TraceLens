"""Stage 3.1 P3 integration tests: dual-snapshot callers, forwarding closures, effects, and OsSandbox verification."""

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
from tracelens.impact.propagation_closure import InversionTargetSpec, analyze_caller_pair
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.semantic.effect_scope import RepoEffectIndex
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _sv(old_src: str, new_src: str, witness: dict[str, object]) -> SemanticVerdict:
    return SemanticVerdict(
        expr_old=old_src, expr_new=new_src, status=VerdictStatus.DIFFERENT,
        reason="w", verified_witness=witness, input_origin=InputOrigin.STATISTICALLY_INFERRED,
    )


def test_modified_caller_paths_and_transforms_verified_in_sandbox(tmp_path: pathlib.Path) -> None:
    """Modified arg transform, newly guarded caller, and added branch catch divergence in OsSandbox."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def discount(p):\n    return p // 5 if p >= 100 else 0\n",
        "callers.py": (
            "from core import discount\n"
            "def modified_scale(p):\n    return p - discount(p)\n"
            "def newly_guarded(x):\n    return x - discount(x)\n"
            "def added_branch(x):\n    return 0\n"
        ),
    }
    new_files = {
        **old_files,
        "core.py": "def discount(p):\n    return p // 5 if p > 100 else 0\n",
        "callers.py": (
            "from core import discount\n"
            "def modified_scale(p):\n    return p * 2 - discount(p * 2)\n"
            "def newly_guarded(x):\n    if x == 100:\n        return 0\n    return x - discount(x)\n"
            "def added_branch(x):\n    if x >= 100:\n        return discount(x)\n    return 0\n"
        ),
    }
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[_sv(old_files["core.py"], new_files["core.py"], {"p": 100})],
        semantic_metadata=[{"file": "core.py", "symbol": "discount", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_sym["callers:modified_scale"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    # newly_guarded became UNSAT in new_tree for x=100, yet old_tree still invokes discount(100) -> caught!
    assert by_sym["callers:newly_guarded"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_sym["callers:newly_guarded"].inversion_status != "cfg_unsat_unreachable"
    # added_branch was 0 in old_tree, calls discount(100) in new_tree -> sandbox runs x=100!
    assert by_sym["callers:added_branch"].relationship == CallerRelationshipKind.ACTUAL_INVOCATION


def test_unchanged_caller_with_changed_forwarding_helper(tmp_path: pathlib.Path) -> None:
    """Unchanged caller forwarding through changed helper rejects shared Tier B and catches divergence."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def callee(x):\n    return 10 if x == 100 else 0\n",
        "helpers.py": "from core import callee\ndef helper(value):\n    return callee(value)\n",
        "entry.py": "from helpers import helper\ndef calculate(value):\n    return helper(value)\n",
    }
    new_files = {
        **old_files,
        "core.py": "def callee(x):\n    return 99 if x == 100 else 0\n",
        "helpers.py": "from core import callee\ndef helper(value):\n    return callee(value * 2)\n",
    }
    dual = analyze_caller_pair(
        caller_sym="entry:calculate", caller_file="entry.py",
        callee_sym="core:callee", callee_file="core.py",
        old_tree=old_files, new_tree=new_files,
        old_eff=RepoEffectIndex(old_files), new_eff=RepoEffectIndex(new_files),
        old_target=InversionTargetSpec(witness={"x": 100}),
        new_target=InversionTargetSpec(witness={"x": 100}),
    )
    assert dual.shared_reused is False
    assert "helper_implementation_changed" in dual.shared_diagnostic
    assert dual.old_analysis.caller_input == {"value": 100}
    assert dual.new_analysis.caller_input == {"value": 50}


def test_unchanged_caller_with_unchanged_helper_closure(tmp_path: pathlib.Path) -> None:
    """Identical caller + identical helper closure safely reuses shared Tier B and replays in sandbox."""
    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")

    old_files = {
        "core.py": "def callee(x):\n    return x * 2 if x >= 100 else 0\n",
        "helpers.py": "from core import callee\ndef helper(value):\n    return callee(value * 2)\n",
        "entry.py": "from helpers import helper\ndef calculate(value):\n    return helper(value) + 1\n",
    }
    new_files = {**old_files, "core.py": "def callee(x):\n    return x * 2 if x > 100 else 0\n"}

    dual = analyze_caller_pair(
        caller_sym="entry:calculate", caller_file="entry.py",
        callee_sym="core:callee", callee_file="core.py",
        old_tree=old_files, new_tree=new_files,
        old_eff=RepoEffectIndex(old_files), new_eff=RepoEffectIndex(new_files),
        old_target=InversionTargetSpec(witness={"x": 100}),
        new_target=InversionTargetSpec(witness={"x": 100}),
    )
    assert dual.shared_reused is True
    assert "shared_tier_b_closure_identical" in dual.shared_diagnostic
    assert dual.new_analysis.caller_input == {"value": 50}

    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[_sv(old_files["core.py"], new_files["core.py"], {"x": 100})],
        semantic_metadata=[{"file": "core.py", "symbol": "callee", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_sym["entry:calculate"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert by_sym["entry:calculate"].expected_outcome == "201"
    assert by_sym["entry:calculate"].observed_outcome == "1"


def test_changed_helper_effect_profile_and_resolution_swap(tmp_path: pathlib.Path) -> None:
    """Changed helper P2 effect profile and swapped import target reject shared Tier B cleanly."""
    # 1. Helper gains blocking side effect in new_tree
    old_eff_files = {
        "core.py": "def callee(x): return x + 1\n",
        "helpers.py": "from core import callee\ndef helper(v): return callee(v)\n",
        "entry.py": "from helpers import helper\ndef calculate(v): return helper(v)\n",
    }
    new_eff_files = {
        **old_eff_files,
        "helpers.py": "from pathlib import Path\nfrom core import callee\ndef helper(v):\n    Path('/tmp/p3_blocked.log').write_text('x')\n    return callee(v)\n",
    }
    dual_eff = analyze_caller_pair(
        caller_sym="entry:calculate", caller_file="entry.py",
        callee_sym="core:callee", callee_file="core.py",
        old_tree=old_eff_files, new_tree=new_eff_files,
        old_eff=RepoEffectIndex(old_eff_files), new_eff=RepoEffectIndex(new_eff_files),
        old_target=InversionTargetSpec(witness={"x": 10}),
        new_target=InversionTargetSpec(witness={"x": 10}),
    )
    assert dual_eff.shared_reused is False
    assert "helper_effect_profile_changed" in dual_eff.shared_diagnostic
    assert dual_eff.old_analysis.caller_input == {"v": 10}
    assert dual_eff.new_analysis.caller_input is None

    # 2. Identical caller/leaf files where dispatch re-export swaps target across snapshots
    old_res = {
        "core.py": "def callee(x):\n    return 5 if x == 100 else 0\n",
        "mod_a.py": "from core import callee\ndef helper(x):\n    return callee(x)\n",
        "mod_b.py": "from core import callee\ndef helper(x):\n    return callee(x + 10)\n",
        "dispatch.py": "from mod_a import helper\n",
        "entry.py": "from dispatch import helper\ndef run(x):\n    return helper(x)\n",
    }
    new_res = {
        **old_res,
        "core.py": "def callee(x):\n    return 9 if x == 100 else 0\n",
        "dispatch.py": "from mod_b import helper\n",
    }
    dual_res = analyze_caller_pair(
        caller_sym="entry:run", caller_file="entry.py",
        callee_sym="core:callee", callee_file="core.py",
        old_tree=old_res, new_tree=new_res,
        old_eff=RepoEffectIndex(old_res), new_eff=RepoEffectIndex(new_res),
        old_target=InversionTargetSpec(witness={"x": 100}),
        new_target=InversionTargetSpec(witness={"x": 100}),
    )
    assert dual_res.shared_reused is False
    assert "helper_target_resolution_changed" in dual_res.shared_diagnostic
    assert dual_res.old_analysis.caller_input == {"x": 100}
    assert dual_res.new_analysis.caller_input == {"x": 90}

    sb = OsSandbox(work_parent=str(tmp_path))
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    graph = build_project_graph(str(tmp_path), files=new_res)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_res)
    reps = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[_sv(old_res["core.py"], new_res["core.py"], {"x": 100})],
        semantic_metadata=[{"file": "core.py", "symbol": "callee", "lineno": 1}],
        old_files=old_res, new_files=new_res, sandbox=sb,
        policy=ExecutionPolicy(allow_execution=True, allow_sandboxed_propagation=True),
    )
    by_sym = {c.caller_symbol: c for c in reps[0].caller_impacts}
    assert by_sym["entry:run"].propagation_status in (PropagationEpistemic.EXPERIMENTALLY_OBSERVED, PropagationEpistemic.INFERRED)
    assert by_sym["entry:run"].relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
