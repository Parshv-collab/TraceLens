"""Unit and adversarial regression tests for Stage 3.1 P4 formal proof gates."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from tracelens.contracts import (
    CallerRelationshipKind,
    DomainAssumption,
    InputOrigin,
    PropagationEpistemic,
    SemanticVerdict,
    VerdictStatus,
)
from tracelens.impact.propagation import propagate_behavioural_impact
from tracelens.sandbox import OsSandbox
from tracelens.security import ExecutionPolicy
from tracelens.source.graph import build_project_graph
from tracelens.source.graph_extensions import build_extended_graph_intel


def _run_prop(
    tmp_path: Path, old_files: dict[str, str], new_files: dict[str, str],
    verdict: SemanticVerdict, *, sb: OsSandbox | None = None, allow_exec: bool = False,
):
    graph = build_project_graph(str(tmp_path), files=new_files)
    ext = build_extended_graph_intel(str(tmp_path), graph, files=new_files)
    reports = propagate_behavioural_impact(
        str(tmp_path), graph=graph, ext_intel=ext,
        semantic_verdicts=[verdict],
        semantic_metadata=[{"file": "core.py", "symbol": "callee", "lineno": 1}],
        old_files=old_files, new_files=new_files, sandbox=sb,
        base_rev="rev_old_1", head_rev="rev_new_2",
        policy=ExecutionPolicy(allow_execution=allow_exec, allow_sandboxed_propagation=allow_exec),
    )
    return {c.caller_symbol: c for c in reports[0].caller_impacts}


def test_p4_proven_when_full_divergence_predicate_unsat_and_auditable_cert(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef guard_only(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        **old_files,
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n",
    }
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x",
        expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT,
        reason="Diverges for x >= 10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
        input_origin=InputOrigin.TYPE_ANNOTATION,
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:guard_only"]
    assert rec.propagation_status == PropagationEpistemic.PROVEN
    assert rec.relationship == CallerRelationshipKind.POSSIBLE_INVOCATION
    assert rec.unaffected_scope and "callee_divergence_unreachable_within_modeled_domain" in rec.unaffected_scope
    assert "does not claim complete caller equivalence" in rec.unaffected_scope

    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is True
    assert cert["proposition"] == "callee_divergence_unreachable_within_modeled_domain"
    assert cert["revisions"] == {"base_rev": "rev_old_1", "head_rev": "rev_new_2"}
    assert cert["source_identities"]["old_caller_sym"] == "wrap:guard_only"
    assert cert["source_identities"]["new_caller_sym"] == "wrap:guard_only"
    assert len(cert["call_sites"]) == 2
    assert cert["assumptions"]["var_types"] == {"a": "int", "x": "int"}
    assert cert["semantic_expressions"]["expr_old"] == "x + 1 if x >= 10 else x"
    assert cert["solver_config"]["engine"] == "z3" and cert["solver_config"]["fresh_context"] is True
    assert "complete_caller_equivalence_not_claimed" in cert["exclusions"]
    assert all(o["discharged"] for o in cert["obligations"])


def test_p4_refuses_proven_when_witness_unsat_but_alternative_divergence_exists(tmp_path: Path) -> None:
    """Single witness x=10 is UNSAT in guard (a >= 20), but full predicate discovers a >= 20 diverges!"""
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else 0\n",
        "wrap.py": "from core import callee\ndef high_only(a: int) -> int:\n    if a >= 20:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        **old_files,
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else 0\n",
    }
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else 0",
        expr_new="x + 2 if x >= 10 else 0",
        status=VerdictStatus.DIFFERENT,
        reason="Witness x=10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:high_only"]
    assert rec.propagation_status == PropagationEpistemic.INFERRED
    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is False
    alt = rec.inversion_diagnostics.get("alternative_divergence_candidate")
    assert isinstance(alt, dict) and alt["a"] >= 20


def test_p4_models_old_and_new_caller_independently_with_matching_signature(tmp_path: Path) -> None:
    """Matching signature across revisions must NOT reuse new-side UNSAT when old-side is SAT."""
    from tracelens.impact.propagation_closure import InversionTargetSpec, analyze_caller_pair
    from tracelens.impact.propagation_proof import evaluate_unreachability_proof
    from tracelens.semantic.effect_scope import RepoEffectIndex, analyze_caller_effects_pair

    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef wrap(a: int) -> int:\n    if a >= 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef wrap(a: int) -> int:\n    if a < 5:\n        return callee(a)\n    return 0\n",
    }
    dom = DomainAssumption(var_types={"a": "int", "x": "int"})
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x",
        expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT,
        reason="Witness x=10",
        assumptions=dom,
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    assert by_sym["wrap:wrap"].propagation_status != PropagationEpistemic.PROVEN

    # Also verify directly at the P4 proof gate that matching signature does not skip old-side SAT
    old_eff, new_eff = RepoEffectIndex(old_files), RepoEffectIndex(new_files)
    g_new = build_project_graph(str(tmp_path), files=new_files)
    g_old = build_project_graph(str(tmp_path), files=old_files)
    ext_new = build_extended_graph_intel(str(tmp_path), g_new, files=new_files)
    ext_old = build_extended_graph_intel(str(tmp_path), g_old, files=old_files)
    eff_prof = analyze_caller_effects_pair("wrap:wrap", old_files, new_files, g_new, ext_new, old_eff, new_eff, old_graph=g_old, old_ext_intel=ext_old)
    tgt = InversionTargetSpec(witness={"x": 10})
    dual = analyze_caller_pair(caller_sym="wrap:wrap", caller_file="wrap.py", callee_sym="core:callee", callee_file="core.py", old_tree=old_files, new_tree=new_files, old_eff=old_eff, new_eff=new_eff, old_target=tgt, new_target=tgt, dom=dom)
    proof = evaluate_unreachability_proof(
        sv=verdict, dual=dual, eff_prof=eff_prof, active_witness={"x": 10}, dom=dom,
        old_src=old_files["wrap.py"], new_src=new_files["wrap.py"],
        old_caller_sym="wrap:wrap", new_caller_sym="wrap:wrap",
        old_caller_file="wrap.py", new_caller_file="wrap.py",
        old_callee_sym="core:callee", new_callee_sym="core:callee",
        old_callee_src=old_files["core.py"], new_callee_src=new_files["core.py"],
        old_tree=old_files, new_tree=new_files, old_eff=old_eff, new_eff=new_eff,
    )
    assert proof.epistemic == PropagationEpistemic.INFERRED
    assert proof.proof_certificate["proven"] is False
    assert proof.alternative_candidate is not None and proof.alternative_candidate["a"] >= 10


def test_p4_refuses_silent_domain_narrowing_on_untyped_caller(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef untyped_guard(a):\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="Witness x=10", verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:untyped_guard"]
    assert rec.propagation_status == PropagationEpistemic.INFERRED
    cert = rec.inversion_diagnostics["proof_certificate"]
    assert cert["proven"] is False
    assert any("unconstrained_domain_for_param:a" in ex for ex in cert["exclusions"])


@pytest.mark.parametrize(
    "case_name,caller_body,old_expr,new_expr",
    [
        (
            "loop_cap",
            "def f(a: int) -> int:\n    for i in range(6):\n        if a < 10:\n            return callee(a)\n    return 0\n",
            "x + 1 if x >= 10 else x", "x + 2 if x >= 10 else x",
        ),
        (
            "global_mutation",
            "G = 0\ndef f(a: int) -> int:\n    global G\n    G += 1\n    if a < 10:\n        return callee(a)\n    return 0\n",
            "x + 1 if x >= 10 else x", "x + 2 if x >= 10 else x",
        ),
        (
            "caught_in_try",
            "def f(a: int) -> int:\n    try:\n        if a < 10:\n            return callee(a)\n    except Exception:\n        return -1\n    return 0\n",
            "x + 1 if x >= 10 else x", "x + 2 if x >= 10 else x",
        ),
        (
            "callee_outside_z3",
            "def f(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
            "x // 2 if x >= 10 else x", "x // 3 if x >= 10 else x",
        ),
    ],
)
def test_p4_disqualifiers_block_proven(
    tmp_path: Path, case_name: str, caller_body: str, old_expr: str, new_expr: str,
) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return 0\n",
        "wrap.py": f"from core import callee\n{caller_body}",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return 1\n"}
    verdict = SemanticVerdict(
        expr_old=old_expr, expr_new=new_expr, status=VerdictStatus.DIFFERENT,
        reason=case_name, assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    assert by_sym["wrap:f"].propagation_status != PropagationEpistemic.PROVEN


def test_p4_solver_unknown_never_treated_as_unsat(tmp_path: Path) -> None:
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    if a < 10:\n        return callee(a)\n    return 0\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="timeout test",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    with patch("z3.Solver.check", lambda self: __import__("z3").unknown):
        by_sym = _run_prop(tmp_path, old_files, new_files, verdict)
    rec = by_sym["wrap:f"]
    assert rec.propagation_status != PropagationEpistemic.PROVEN


def test_p4_sandbox_multi_probe_remains_experimentally_observed(tmp_path: Path) -> None:
    sb = OsSandbox()
    if not sb.is_available():
        pytest.skip("Bubblewrap (bwrap) unavailable on this host")
    old_files = {
        "core.py": "def callee(x: int) -> int:\n    return x + 1 if x >= 10 else x\n",
        "wrap.py": "from core import callee\ndef f(a: int) -> int:\n    return callee(a)\n",
    }
    new_files = {**old_files, "core.py": "def callee(x: int) -> int:\n    return x + 2 if x >= 10 else x\n"}
    verdict = SemanticVerdict(
        expr_old="x + 1 if x >= 10 else x", expr_new="x + 2 if x >= 10 else x",
        status=VerdictStatus.DIFFERENT, reason="Witness x=10",
        assumptions=DomainAssumption(var_types={"a": "int", "x": "int"}),
        verified_witness={"x": 10},
    )
    by_sym = _run_prop(tmp_path, old_files, new_files, verdict, sb=sb, allow_exec=True)
    rec = by_sym["wrap:f"]
    assert rec.relationship == CallerRelationshipKind.DEMONSTRATED_DIVERGENCE
    assert rec.propagation_status == PropagationEpistemic.EXPERIMENTALLY_OBSERVED
